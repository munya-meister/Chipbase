import { createDecipheriv } from 'node:crypto';
import pg from 'pg';

type EncryptedConnection = {
  connection_ciphertext: string;
  connection_iv: string;
  connection_tag: string;
};

const pools = new Map<string, { pool: pg.Pool; fingerprint: string }>();
const MAX_CACHED_PROJECT_POOLS = 25;

const encryptionKey = () => {
  const value = process.env.CHIPBASE_ENCRYPTION_KEY;
  if (!value) throw new Error('CHIPBASE_ENCRYPTION_KEY is not configured');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32) throw new Error('CHIPBASE_ENCRYPTION_KEY must be base64 for exactly 32 bytes');
  return key;
};

const decryptConnectionString = (record: EncryptedConnection) => {
  const decipher = createDecipheriv(
    'aes-256-gcm',
    encryptionKey(),
    Buffer.from(record.connection_iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(record.connection_tag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(record.connection_ciphertext, 'base64')),
    decipher.final()
  ]).toString('utf8');
  if (!/^postgres(ql)?:\/\//i.test(plaintext)) {
    throw new Error('Stored project connection string is invalid');
  }
  return plaintext;
};

/**
 * Returns a bounded, per-project pool. Connection strings are decrypted only
 * inside the API process and are never returned to clients or logged.
 */
export async function getProjectConnectionPool(
  projectId: string,
  record: EncryptedConnection
): Promise<pg.Pool> {
  const fingerprint = record.connection_ciphertext + ':' + record.connection_iv + ':' + record.connection_tag;
  const cached = pools.get(projectId);
  if (cached && cached.fingerprint === fingerprint) {
    pools.delete(projectId);
    pools.set(projectId, cached);
    return cached.pool;
  }
  if (cached) {
    pools.delete(projectId);
    await cached.pool.end().catch(() => undefined);
  }

  const connectionString = decryptConnectionString(record);
  const pool = new pg.Pool({
    connectionString,
    max: 3,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 8000,
    ssl: { rejectUnauthorized: true }
  });
  pool.on('error', () => {
    // Do not log connection strings or provider errors that may contain details.
  });
  pools.set(projectId, { pool, fingerprint });

  while (pools.size > MAX_CACHED_PROJECT_POOLS) {
    const oldest = pools.entries().next().value as [string, { pool: pg.Pool; fingerprint: string }] | undefined;
    if (!oldest) break;
    pools.delete(oldest[0]);
    await oldest[1].pool.end().catch(() => undefined);
  }
  return pool;
}

export async function closeProjectConnectionPools() {
  const active = Array.from(pools.values(), (entry) => entry.pool);
  pools.clear();
  await Promise.all(active.map((pool) => pool.end().catch(() => undefined)));
}
