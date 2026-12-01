import { createCipheriv, randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type pg from 'pg';

type Developer = { id: string } | null;
type GetUser = (cookie?: string) => Promise<Developer>;

const validId = (id: string) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

const encryptionKey = () => {
  const value = process.env.CHIPBASE_ENCRYPTION_KEY;
  if (!value) throw new Error('CHIPBASE_ENCRYPTION_KEY is not configured');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32) throw new Error('CHIPBASE_ENCRYPTION_KEY must be base64 for exactly 32 bytes');
  return key;
};

const encrypt = (plaintext: string) => {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    ciphertext: ciphertext.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64')
  };
};

const neonRequest = async (path: string, method = 'GET', body?: object) => {
  const apiKey = process.env.NEON_API_KEY;
  if (!apiKey) throw new Error('NEON_API_KEY is not configured');
  const response = await fetch('https://console.neon.tech/api/v2' + path, {
    method,
    headers: {
      Authorization: 'Bearer ' + apiKey,
      Accept: 'application/json',
      'Content-Type': 'application/json'
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(20000)
  });
  const payload = await response.json().catch(() => ({})) as Record<string, any>;
  if (!response.ok) {
    const error = new Error('Neon API request failed');
    Object.assign(error, { status: response.status, neonCode: payload.code || 'NEON_API_ERROR' });
    throw error;
  }
  return payload;
};

const safeErrorCode = (error: unknown) => {
  if (typeof error === 'object' && error !== null && 'neonCode' in error &&
      typeof error.neonCode === 'string' && /^[A-Z0-9_]{1,48}$/.test(error.neonCode)) return error.neonCode;
  if (error instanceof Error && /CHIPBASE_ENCRYPTION_KEY|NEON_API_KEY/.test(error.message)) return 'PROVIDER_CONFIGURATION';
  return 'PROVISIONING_FAILED';
};

export async function registerIsolatedDatabaseProvisioning(
  server: FastifyInstance,
  pool: pg.Pool | null,
  getUser: GetUser
) {
  if (!pool) return;

  await pool.query(`CREATE TABLE IF NOT EXISTS project_isolated_databases (
    project_id uuid PRIMARY KEY REFERENCES developer_projects(id) ON DELETE CASCADE,
    provider text NOT NULL DEFAULT 'neon',
    provider_project_id text UNIQUE,
    provider_branch_id text,
    operation_ids text[] NOT NULL DEFAULT ARRAY[]::text[],
    database_name text NOT NULL,
    role_name text NOT NULL,
    status text NOT NULL DEFAULT 'not_provisioned'
      CHECK (status IN ('not_provisioned','provisioning','ready','failed')),
    connection_ciphertext text,
    connection_iv text,
    connection_tag text,
    error_code text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    provisioned_at timestamptz,
    CHECK (
      (status = 'ready' AND provider_project_id IS NOT NULL AND provider_branch_id IS NOT NULL
        AND connection_ciphertext IS NOT NULL AND connection_iv IS NOT NULL AND connection_tag IS NOT NULL)
      OR status <> 'ready'
    )
  )`);

  await pool.query('ALTER TABLE project_isolated_databases ADD COLUMN IF NOT EXISTS operation_ids text[] NOT NULL DEFAULT ARRAY[]::text[]');

  const ownedProject = async (projectId: string, cookie?: string) => {
    const user = await getUser(cookie);
    if (!user || !validId(projectId)) return null;
    const result = await pool.query(
      'SELECT id,name,slug FROM developer_projects WHERE id=$1 AND developer_id=$2',
      [projectId, user.id]
    );
    return result.rows[0] || null;
  };

  server.get<{ Params: { id: string } }>('/api/developer/projects/:id/isolated-database', async (request, reply) => {
    try {
      const project = await ownedProject(request.params.id, request.headers.cookie);
      if (!project) return reply.code(404).send({ error: 'Project not found' });
      const result = await pool.query(
        `SELECT provider,status,provider_project_id,provider_branch_id,database_name,role_name,
          error_code,created_at,updated_at,provisioned_at
         FROM project_isolated_databases WHERE project_id=$1`,
        [request.params.id]
      );
      return { database: result.rows[0] || { provider: 'neon', status: 'not_provisioned' } };
    } catch {
      return reply.code(503).send({ error: 'Unable to retrieve isolated database status' });
    }
  });

  server.post<{ Params: { id: string } }>('/api/developer/projects/:id/provision-isolated', async (request, reply) => {
    const project = await ownedProject(request.params.id, request.headers.cookie);
    if (!project) return reply.code(404).send({ error: 'Project not found' });

    const orgId = process.env.NEON_ORG_ID;
    if (!orgId || !process.env.NEON_API_KEY || !process.env.CHIPBASE_ENCRYPTION_KEY) {
      return reply.code(503).send({ error: 'Isolated database provisioning is not configured' });
    }

    try {
      // The row is claimed before calling the provider. Concurrent requests cannot
      // create multiple Neon projects for the same Chipbase project.
      const claim = await pool.query(
        `INSERT INTO project_isolated_databases(project_id,database_name,role_name,status)
         VALUES($1,'chipbase','chipbase_owner','provisioning')
         ON CONFLICT(project_id) DO NOTHING RETURNING project_id`,
        [request.params.id]
      );
      const current = await pool.query(
        'SELECT * FROM project_isolated_databases WHERE project_id=$1',
        [request.params.id]
      );
      let row = current.rows[0];

      if (row.status === 'ready') {
        return { database: { status: 'ready', provider: 'neon', provider_project_id: row.provider_project_id } };
      }
      if (claim.rowCount === 0 && row.status === 'provisioning' && row.updated_at &&
          Date.now() - new Date(row.updated_at).getTime() < 60000 && !row.provider_project_id) {
        return reply.code(202).send({ database: { status: 'provisioning' }, message: 'Provisioning is already in progress.' });
      }

      if (row.status !== 'provisioning') {
        await pool.query(
          `UPDATE project_isolated_databases SET status='provisioning',error_code=NULL,updated_at=now()
           WHERE project_id=$1`,
          [request.params.id]
        );
        row.status = 'provisioning';
      }

      let providerProjectId = row.provider_project_id as string | null;
      let branchId = row.provider_branch_id as string | null;

      if (!providerProjectId) {
        const safeSlug = String(project.slug).replace(/[^a-z0-9-]/gi, '-').slice(0, 35);
        const neonProjectName = 'chipbase-' + safeSlug + '-' + request.params.id.slice(0, 8);
        // Reconcile by deterministic name before POST: project creation is non-idempotent,
        // and a network interruption can happen after Neon creates the project but before
        // Chipbase persists the returned ID.
        const existing = await neonRequest('/projects?' + new URLSearchParams({
          org_id: orgId, search: neonProjectName, limit: '100'
        }).toString());
        const matched = (existing.projects || []).find((item: any) => item.name === neonProjectName);
        const created = matched ? { project: matched } : await neonRequest('/projects', 'POST', {
          project: {
            name: neonProjectName,
            org_id: orgId,
            region_id: process.env.NEON_REGION_ID || 'aws-us-east-2',
            pg_version: 17,
            branch: { name: 'main', database_name: row.database_name, role_name: row.role_name }
          }
        });
        providerProjectId = created.project?.id;
        branchId = created.branch?.id || created.project?.default_branch_id || null;
        if (!providerProjectId) throw new Error('Neon response did not include a project ID');
        const operationIds = Array.isArray(created.operations)
          ? created.operations.map((operation: any) => operation.id).filter((id: unknown): id is string => typeof id === 'string')
          : [];
        await pool.query(
          `UPDATE project_isolated_databases SET provider_project_id=$2,provider_branch_id=$3,
            operation_ids=$4,updated_at=now() WHERE project_id=$1`,
          [request.params.id, providerProjectId, branchId, operationIds]
        );
        row.operation_ids = operationIds;
      }

      const operationIds: string[] = Array.isArray(row.operation_ids) ? row.operation_ids : [];
      if (operationIds.length) {
        const deadline = Date.now() + 15000;
        let allFinished = false;
        while (Date.now() < deadline) {
          const states = await Promise.all(operationIds.map(async (operationId) => {
            const result = await neonRequest('/projects/' + encodeURIComponent(providerProjectId!) +
              '/operations/' + encodeURIComponent(operationId));
            return result.operation?.status as string | undefined;
          }));
          if (states.some((status) => status === 'failed' || status === 'error' || status === 'cancelled')) {
            throw new Error('Neon project provisioning operation failed');
          }
          allFinished = states.every((status) => status === 'finished' || status === 'skipped');
          if (allFinished) break;
          await new Promise((resolve) => setTimeout(resolve, 1000));
        }
        if (!allFinished) {
          return reply.code(202).send({
            database: { status: 'provisioning', provider: 'neon', provider_project_id: providerProjectId },
            message: 'Neon is still preparing the isolated database. Check status and retry shortly.'
          });
        }
        await pool.query(
          'UPDATE project_isolated_databases SET operation_ids=ARRAY[]::text[],updated_at=now() WHERE project_id=$1',
          [request.params.id]
        );
      }

      if (!branchId) {
        const branches = await neonRequest('/projects/' + encodeURIComponent(providerProjectId) + '/branches');
        const branch = (branches.branches || []).find((item: any) => item.default) || branches.branches?.[0];
        branchId = branch?.id || null;
        if (!branchId) throw new Error('Neon project branch is not available yet');
        await pool.query(
          'UPDATE project_isolated_databases SET provider_branch_id=$2,updated_at=now() WHERE project_id=$1',
          [request.params.id, branchId]
        );
      }

      const uriResult = await neonRequest(
        '/projects/' + encodeURIComponent(providerProjectId) + '/connection_uri?' +
        new URLSearchParams({
          branch_id: branchId,
          database_name: row.database_name,
          role_name: row.role_name,
          pooled: 'true'
        }).toString()
      );
      if (typeof uriResult.uri !== 'string' || !uriResult.uri.startsWith('postgres')) {
        throw new Error('Neon did not return a valid connection URI');
      }

      const encrypted = encrypt(uriResult.uri);
      await pool.query(
        `UPDATE project_isolated_databases SET status='ready',connection_ciphertext=$2,
          connection_iv=$3,connection_tag=$4,error_code=NULL,provisioned_at=now(),updated_at=now()
         WHERE project_id=$1`,
        [request.params.id, encrypted.ciphertext, encrypted.iv, encrypted.tag]
      );
      await pool.query(
        "UPDATE developer_projects SET status='ready' WHERE id=$1 AND developer_id=$2",
        [request.params.id, (await getUser(request.headers.cookie))?.id]
      );
      return reply.code(201).send({
        database: { status: 'ready', provider: 'neon', provider_project_id: providerProjectId, branch_id: branchId },
        message: 'An isolated PostgreSQL database has been provisioned. Credentials are encrypted at rest and are not returned by this endpoint.'
      });
    } catch (error) {
      const code = safeErrorCode(error);
      server.log.error({ projectId: request.params.id, provider: 'neon', errorCode: code }, 'Isolated database provisioning failed');
      await pool.query(
        "UPDATE project_isolated_databases SET status='failed',error_code=$2,updated_at=now() WHERE project_id=$1",
        [request.params.id, code]
      ).catch(() => undefined);
      return reply.code(503).send({ error: 'Unable to provision isolated database', code });
    }
  });
}
