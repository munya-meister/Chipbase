import {randomBytes,createHash} from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import { closeProjectConnectionPools, getProjectConnectionPool } from './project-connection-manager.js';

type Developer = { id: string } | null;
type GetUser = (cookie?: string) => Promise<Developer>;

// Phase 04: one private PostgreSQL schema per developer project.
// This does NOT create separate databases, credentials, storage or public data APIs.
export async function registerProjectProvisioning(server: FastifyInstance, pool: pg.Pool | null, getUser: GetUser) {
  server.addHook('onClose', async () => { await closeProjectConnectionPools(); });
  if (pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS project_databases (
      project_id uuid PRIMARY KEY REFERENCES developer_projects(id) ON DELETE CASCADE,
      schema_name text NOT NULL UNIQUE,
      provisioned_at timestamptz NOT NULL DEFAULT now()
    )`);
  }
  if (pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS project_api_keys (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      project_id uuid NOT NULL REFERENCES developer_projects(id) ON DELETE CASCADE,
      name varchar(80) NOT NULL,
      key_prefix varchar(24) NOT NULL,
      key_hash char(64) NOT NULL UNIQUE,
      permissions text[] NOT NULL DEFAULT ARRAY['read']::text[],
      created_at timestamptz NOT NULL DEFAULT now(),
      revoked_at timestamptz
    )`);
    await pool.query('CREATE INDEX IF NOT EXISTS project_api_keys_project_idx ON project_api_keys(project_id)');
  }
  // Keys are hashed at rest, displayed once, and scoped to a single owner-verified project.
  // Keys grant server-to-server read-only access when the read permission is present.
  const apiKeyOwner = async (projectId:string, cookie?:string) => {
    const user=await getUser(cookie);
    if(!user || !pool || !/^[0-9a-f-]{36}$/i.test(projectId)) return null;
    const owned=await pool.query('SELECT id FROM developer_projects WHERE id=$1 AND developer_id=$2',[projectId,user.id]);
    return owned.rowCount ? user : null;
  };
  server.get<{Params:{id:string}}>('/api/developer/projects/:id/api-keys',async(request,reply)=>{
    try {
      const owner=await apiKeyOwner(request.params.id,request.headers.cookie);
      if(!owner)return reply.code(404).send({error:'Project not found or not authorized'});
      const keys=await pool!.query('SELECT id,name,key_prefix,permissions,created_at,revoked_at FROM project_api_keys WHERE project_id=$1 ORDER BY created_at DESC LIMIT 100',[request.params.id]);
      return {keys:keys.rows,public_access_enabled:false};
    }catch{return reply.code(503).send({error:'Unable to list API keys'});}
  });
  server.post<{Params:{id:string};Body:{name:string;permissions?:string[]}}>('/api/developer/projects/:id/api-keys',{
    schema:{body:{type:'object',additionalProperties:false,required:['name'],properties:{
      name:{type:'string',minLength:1,maxLength:80},
      permissions:{type:'array',minItems:1,maxItems:2,uniqueItems:true,items:{type:'string',enum:['read','write']}}
    }}}
  },async(request,reply)=>{
    try {
      const owner=await apiKeyOwner(request.params.id,request.headers.cookie);
      if(!owner)return reply.code(404).send({error:'Project not found or not authorized'});
      const permissions=request.body.permissions||['read'];
      const raw='cb_live_'+randomBytes(32).toString('base64url');
      const hash=createHash('sha256').update(raw).digest('hex');
      const prefix=raw.slice(0,16);
      const result=await pool!.query('INSERT INTO project_api_keys(project_id,name,key_prefix,key_hash,permissions) VALUES($1,$2,$3,$4,$5) RETURNING id,name,key_prefix,permissions,created_at',[request.params.id,request.body.name.trim(),prefix,hash,permissions]);
      return reply.code(201).send({key:raw,metadata:result.rows[0],warning:'Save this secret now. It cannot be retrieved again. Read-only server-to-server Data API is available for keys with read permission.'});
    }catch{return reply.code(503).send({error:'Unable to create API key'});}
  });
  server.delete<{Params:{id:string;keyId:string}}>('/api/developer/projects/:id/api-keys/:keyId',async(request,reply)=>{
    try {
      const owner=await apiKeyOwner(request.params.id,request.headers.cookie);
      if(!owner)return reply.code(404).send({error:'Project not found or not authorized'});
      if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(request.params.keyId))return reply.code(400).send({error:'Invalid key ID'});
      const result=await pool!.query('UPDATE project_api_keys SET revoked_at=now() WHERE project_id=$1 AND id=$2 AND revoked_at IS NULL RETURNING id',[request.params.id,request.params.keyId]);
      if(!result.rowCount)return reply.code(404).send({error:'Active key not found'});
      return {revoked:true};
    }catch{return reply.code(503).send({error:'Unable to revoke API key'});}
  });
  // Server-to-server, read-only Data API. The bearer secret must never be
  // embedded in browser JavaScript or transmitted in a URL.
  server.get<{Params:{id:string;table:string};Querystring:{limit?:number}}>('/api/data/:id/:table',{
    schema:{querystring:{type:'object',additionalProperties:false,properties:{limit:{type:'integer',minimum:1,maximum:100}}}}
  },async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    reply.header('X-Content-Type-Options','nosniff');
    if(!pool)return reply.code(503).send({error:'Database unavailable'});
    const auth=request.headers.authorization||'';
    if(!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return reply.code(401).send({error:'Valid project API key required'});
    const projectIdValid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(request.params.id);
    const tableValid=/^[a-z][a-z0-9_]{0,47}$/.test(request.params.table);
    if(!projectIdValid || !tableValid)
      return reply.code(400).send({error:'Invalid project or table',invalid_fields:[...(!projectIdValid?['project_id']:[]),...(!tableValid?['table']:[])],hint:'Verify the exact request URL and remove any placeholder text.'});
    try{
      const keyHash=createHash('sha256').update(auth.slice(7)).digest('hex');
      const authorized=await pool.query(
        `SELECT d.schema_name,i.status AS isolated_status,
          i.connection_ciphertext,i.connection_iv,i.connection_tag
         FROM project_api_keys k
         LEFT JOIN project_databases d ON d.project_id=k.project_id
         LEFT JOIN project_isolated_databases i ON i.project_id=k.project_id
         WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
           AND 'read'=ANY(k.permissions) LIMIT 1`,[request.params.id,keyHash]);
      if(!authorized.rowCount)return reply.code(403).send({error:'API key not authorized for this project or permission'});
      const record=authorized.rows[0];
      const isolatedReady=record.isolated_status==='ready' &&
        record.connection_ciphertext && record.connection_iv && record.connection_tag;
      const dataPool: pg.Pool = isolatedReady
        ? await getProjectConnectionPool(request.params.id, record)
        : pool;
      const schema=isolatedReady ? 'public' : record.schema_name;
      if(!schema)return reply.code(409).send({error:'Project database has not been provisioned'});
      // Schema comes from internal provisioning; table name is strictly validated.
      const found=await dataPool.query(`SELECT 1 FROM information_schema.tables
        WHERE table_schema=$1 AND table_name=$2 AND table_type='BASE TABLE'`,[schema,request.params.table]);
      if(!found.rowCount)return reply.code(404).send({error:'Table not found'});
      const limit=request.query.limit||25;
      const safeSchema='"'+String(schema).replace(/"/g,'""')+'"';
      const safeTable='"'+request.params.table+'"';
      const rows=await dataPool.query('SELECT * FROM '+safeSchema+'.'+safeTable+' LIMIT $1',[limit]);
      return {data:rows.rows,count:rows.rowCount,limit};
    }catch{
      return reply.code(503).send({error:'Unable to retrieve project data'});
    }
  });
  const schemaName = (id: string) => 'cb_' + id.replace(/-/g, '');
  const validId = (id: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

  server.get<{Params:{id:string}}>('/api/developer/projects/:id/database', async (request, reply) => {
    try {
      const user = await getUser(request.headers.cookie);
      if (!user) return reply.code(401).send({error:'Not signed in'});
      if (!validId(request.params.id)) return reply.code(400).send({error:'Invalid project ID'});
      if (!pool) return reply.code(503).send({error:'Database unavailable'});
      const result = await pool.query(
        `SELECT p.id,p.status,d.schema_name,d.provisioned_at
         FROM developer_projects p LEFT JOIN project_databases d ON d.project_id=p.id
         WHERE p.id=$1 AND p.developer_id=$2`, [request.params.id,user.id]);
      if (!result.rowCount) return reply.code(404).send({error:'Project not found'});
      const row = result.rows[0];
      return {database:{status:row.schema_name?'ready':'not_provisioned',schema_name:row.schema_name,provisioned_at:row.provisioned_at}};
    } catch {
      return reply.code(503).send({error:'Unable to retrieve database status'});
    }
  });

  server.post<{Params:{id:string}}>('/api/developer/projects/:id/provision', async (request, reply) => {
    const user = await getUser(request.headers.cookie);
    if (!user) return reply.code(401).send({error:'Not signed in'});
    const id = request.params.id;
    if (!validId(id)) return reply.code(400).send({error:'Invalid project ID'});
    if (!pool) return reply.code(503).send({error:'Database unavailable'});
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const owned = await client.query('SELECT id FROM developer_projects WHERE id=$1 AND developer_id=$2 FOR UPDATE',[id,user.id]);
      if (!owned.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({error:'Project not found'});
      }
      const name = schemaName(id);
      // Derived only from a validated UUID, never from user-supplied SQL identifiers.
      await client.query('CREATE SCHEMA IF NOT EXISTS "'+name+'"');
      await client.query('REVOKE ALL ON SCHEMA "'+name+'" FROM PUBLIC');
      await client.query(
        'INSERT INTO project_databases(project_id,schema_name) VALUES($1,$2) ON CONFLICT(project_id) DO NOTHING',[id,name]);
      await client.query("UPDATE developer_projects SET status='ready' WHERE id=$1 AND developer_id=$2",[id,user.id]);
      await client.query('COMMIT');
      return reply.code(200).send({database:{status:'ready',schema_name:name},message:'Private project schema provisioned. Public database access is not enabled.'});
    } catch (error) {
      try {await client.query('ROLLBACK');} catch {}
      const code = typeof error==='object'&&error!==null&&'code' in error&&typeof error.code==='string'?error.code:'UNKNOWN';
      server.log.error({databaseErrorCode:code},'Project schema provisioning failed');
      return reply.code(503).send({error:'Unable to provision project schema'});
    } finally {
      client.release();
    }
  });
  // Restricted database studio: owner-only, allowlisted identifiers and column types.
  const identifier = (s:string) => /^[a-z][a-z0-9_]{0,47}$/.test(s);
  const quoted = (s:string) => '"'+s+'"';
  const resolveSchema = async(id:string,userId:string) => {
    if(!pool||!validId(id))return null;
    const r=await pool.query(`SELECT d.schema_name,i.status AS isolated_status,
      i.connection_ciphertext,i.connection_iv,i.connection_tag
      FROM developer_projects p
      LEFT JOIN project_databases d ON d.project_id=p.id
      LEFT JOIN project_isolated_databases i ON i.project_id=p.id
      WHERE p.id=$1 AND p.developer_id=$2`,[id,userId]);
    if(!r.rowCount)return null;
    const row=r.rows[0];
    const isolatedReady=row.isolated_status==='ready'&&row.connection_ciphertext&&row.connection_iv&&row.connection_tag;
    if(isolatedReady){
      const projectPool=await getProjectConnectionPool(id,row);
      return {schema:'public' as string,pool:projectPool};
    }
    if(!row.schema_name)return null;
    return {schema:row.schema_name as string,pool};
  };
  const types:Record<string,string>={text:'text',integer:'integer',boolean:'boolean',numeric:'numeric',timestamp:'timestamptz',uuid:'uuid'};
  server.get<{Params:{id:string}}>('/api/developer/projects/:id/tables',async(request,reply)=>{
    try {
      const user=await getUser(request.headers.cookie);
      if(!user)return reply.code(401).send({error:'Not signed in'});
      const target=await resolveSchema(request.params.id,user.id);
      if(!target)return reply.code(404).send({error:'Provisioned project not found'});
      const r=await target.pool.query(`SELECT table_name,column_name,data_type,is_nullable,ordinal_position
        FROM information_schema.columns WHERE table_schema=$1 ORDER BY table_name,ordinal_position`,[target.schema]);
      const grouped:Record<string,{name:string;columns:{name:string;type:string;nullable:boolean}[]}>=Object.create(null);
      for(const row of r.rows){
        if(!Object.hasOwn(grouped,row.table_name))grouped[row.table_name]={name:row.table_name,columns:[]};
        grouped[row.table_name].columns.push({name:row.column_name,type:row.data_type,nullable:row.is_nullable==='YES'});
      }
      return {tables:Object.values(grouped)};
    }catch{return reply.code(503).send({error:'Unable to list database tables'});}
  });
  server.post<{Params:{id:string};Body:{name:string;columns:{name:string;type:string}[]}}>('/api/developer/projects/:id/tables',{
    schema:{body:{type:'object',additionalProperties:false,required:['name','columns'],properties:{
      name:{type:'string',minLength:1,maxLength:48},
      columns:{type:'array',minItems:1,maxItems:20,items:{type:'object',additionalProperties:false,required:['name','type'],properties:{name:{type:'string',minLength:1,maxLength:48},type:{type:'string',enum:['text','integer','boolean','numeric','timestamp','uuid']}}}}
    }}}
  },async(request,reply)=>{
    try {
      const user=await getUser(request.headers.cookie);
      if(!user)return reply.code(401).send({error:'Not signed in'});
      const target=await resolveSchema(request.params.id,user.id);
      if(!target)return reply.code(404).send({error:'Provisioned project not found'});
      const {name,columns}=request.body;
      if(!identifier(name)||!columns.every(c=>identifier(c.name)&&types[c.type])||new Set(columns.map(c=>c.name)).size!==columns.length||columns.some(c=>c.name==='id'))return reply.code(400).send({error:'Invalid table or column names'});
      const defs=['"id" uuid PRIMARY KEY DEFAULT gen_random_uuid()',...columns.map(c=>quoted(c.name)+' '+types[c.type])];
      await target.pool.query('CREATE TABLE '+quoted(target.schema)+'.'+quoted(name)+' ('+defs.join(',')+')');
      return reply.code(201).send({table:name});
    }catch(error){
      if(typeof error==='object'&&error!==null&&'code' in error&&error.code==='42P07')return reply.code(409).send({error:'Table already exists'});
      server.log.error('Database studio table creation failed');
      return reply.code(503).send({error:'Unable to create table'});
    }
  });
  server.get<{Params:{id:string;table:string}}>('/api/developer/projects/:id/tables/:table/rows',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);
      if(!user)return reply.code(401).send({error:'Not signed in'});
      const target=await resolveSchema(request.params.id,user.id);
      if(!target)return reply.code(404).send({error:'Provisioned project not found'});
      const name=request.params.table;
      if(!identifier(name))return reply.code(400).send({error:'Invalid table name'});
      const exists=await target.pool.query(`SELECT 1 FROM information_schema.tables WHERE table_schema=$1 AND table_name=$2 AND table_type='BASE TABLE'`,[target.schema,name]);
      if(!exists.rowCount)return reply.code(404).send({error:'Table not found'});
      const result=await target.pool.query('SELECT * FROM '+quoted(target.schema)+'.'+quoted(name)+' LIMIT 100');
      return {rows:result.rows,limit:100};
    }catch{return reply.code(503).send({error:'Unable to retrieve rows'});}
  });

  // Phase 3 foundation: authenticated project API discovery, never a public data endpoint.
  server.get<{Params:{id:string}}>('/api/developer/projects/:id/data-api', async (request, reply) => {
    try {
      const user = await getUser(request.headers.cookie);
      if (!user) return reply.code(401).send({error:'Not signed in'});
      if (!validId(request.params.id)) return reply.code(400).send({error:'Invalid project ID'});
      const target = await resolveSchema(request.params.id, user.id);
      if (!target) return reply.code(404).send({error:'Provisioned project not found'});
      const result = await target.pool.query(
        'SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type=$2 ORDER BY table_name',
        [target.schema, 'BASE TABLE']);
      return {
        project_id: request.params.id,
        status: 'private_preview',
        public_access_enabled: false,
        authentication: 'developer_session',
        tables: result.rows.map((row:{table_name:string})=>row.table_name),
        note: 'Application API keys and public REST access are not enabled. Do not embed developer cookies in applications.'
      };
    } catch {
      return reply.code(503).send({error:'Unable to retrieve project API configuration'});
    }
  });

  // v0.8.0: developer-only CRUD. No public data API or cross-project access.
  const getTable=async(id:string,table:string,userId:string)=>{
    const target=await resolveSchema(id,userId);
    if(!target||!identifier(table))return null;
    const r=await target.pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[target.schema,table]);
    if(!r.rows.length||!r.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema:target.schema,pool:target.pool,columns:r.rows as {column_name:string;data_type:string}[]};
  };
  const editableTypes=new Set(['text','integer','boolean','numeric','timestamp with time zone','uuid']);
  const validValue=(value:unknown,type:string)=>{
    if(value===null)return true;
    if(type==='text')return typeof value==='string'&&value.length<=10000;
    if(type==='boolean')return typeof value==='boolean';
    if(type==='integer')return typeof value==='number'&&Number.isSafeInteger(value)&&value>=-2147483648&&value<=2147483647;
    if(type==='numeric')return typeof value==='number'&&Number.isFinite(value);
    if(type==='uuid')return typeof value==='string'&&validId(value);
    if(type==='timestamp with time zone')return typeof value==='string'&&value.length<=40&&!Number.isNaN(Date.parse(value));
    return false;
  };
  const checkValues=(values:Record<string,unknown>,columns:{column_name:string;data_type:string}[])=>{
    const allowed=new Map(columns.filter(c=>c.column_name!=='id'&&editableTypes.has(c.data_type)).map(c=>[c.column_name,c.data_type]));
    return Object.keys(values).length<=40&&Object.entries(values).every(([key,value])=>allowed.has(key)&&validValue(value,allowed.get(key)!));
  };
  const mutationSchema={body:{type:'object',additionalProperties:false,required:['values'],properties:{
    values:{type:'object',minProperties:1,maxProperties:40,additionalProperties:{anyOf:[{type:'string',maxLength:10000},{type:'number'},{type:'boolean'},{type:'null'}]}}
  }}} as const;
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/developer/projects/:id/tables/:table/rows',{schema:mutationSchema},async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const result=await t.pool.query('INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+keys.map((_,i)=>'
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record; check column types and required values'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',{schema:mutationSchema},async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId)||!checkValues(request.body.values,t.columns))return reply.code(400).send({error:'Invalid record or values'});
      const keys=Object.keys(request.body.values);
      const result=await t.pool.query('UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+keys.map((k,i)=>quoted(k)+'=
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await t.pool.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name,i.status AS isolated_status,
      i.connection_ciphertext,i.connection_iv,i.connection_tag FROM project_api_keys k
      LEFT JOIN project_databases d ON d.project_id=k.project_id
      LEFT JOIN project_isolated_databases i ON i.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const row=access.rows[0];
    const isolatedReady=row.isolated_status==='ready'&&row.connection_ciphertext&&row.connection_iv&&row.connection_tag;
    const targetPool:pg.Pool=isolatedReady?await getProjectConnectionPool(id,row):pool;
    const schema=isolatedReady?'public':row.schema_name as string|undefined;
    if(!schema)return null;
    const columns=await targetPool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,pool:targetPool,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await t.pool.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await t.pool.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await t.pool.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
+(i+1)).join(',')+') RETURNING *',keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record; check column types and required values'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',{schema:mutationSchema},async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId)||!checkValues(request.body.values,t.columns))return reply.code(400).send({error:'Invalid record or values'});
      const keys=Object.keys(request.body.values);
      const result=await pool!.query('UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',')+' WHERE "id"=$'+(keys.length+1)+' RETURNING *',[...keys.map(k=>request.body.values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await pool!.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name FROM project_api_keys k
      JOIN project_databases d ON d.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const schema=access.rows[0].schema_name as string;
    const columns=await pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await pool!.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await pool!.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await pool!.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
+(i+1)).join(',')+' WHERE "id"=
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await pool!.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name FROM project_api_keys k
      JOIN project_databases d ON d.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const schema=access.rows[0].schema_name as string;
    const columns=await pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await pool!.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await pool!.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await pool!.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
+(i+1)).join(',')+') RETURNING *',keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record; check column types and required values'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',{schema:mutationSchema},async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId)||!checkValues(request.body.values,t.columns))return reply.code(400).send({error:'Invalid record or values'});
      const keys=Object.keys(request.body.values);
      const result=await pool!.query('UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',')+' WHERE "id"=$'+(keys.length+1)+' RETURNING *',[...keys.map(k=>request.body.values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await pool!.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name FROM project_api_keys k
      JOIN project_databases d ON d.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const schema=access.rows[0].schema_name as string;
    const columns=await pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await pool!.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await pool!.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await pool!.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
+(keys.length+1)+' RETURNING *',[...keys.map(k=>request.body.values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await pool!.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name FROM project_api_keys k
      JOIN project_databases d ON d.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const schema=access.rows[0].schema_name as string;
    const columns=await pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await pool!.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await pool!.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await pool!.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
+(i+1)).join(',')+') RETURNING *',keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record; check column types and required values'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',{schema:mutationSchema},async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId)||!checkValues(request.body.values,t.columns))return reply.code(400).send({error:'Invalid record or values'});
      const keys=Object.keys(request.body.values);
      const result=await pool!.query('UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',')+' WHERE "id"=$'+(keys.length+1)+' RETURNING *',[...keys.map(k=>request.body.values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record; check values'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/developer/projects/:id/tables/:table/rows/:rowId',async(request,reply)=>{
    try{
      const user=await getUser(request.headers.cookie);if(!user)return reply.code(401).send({error:'Not signed in'});
      const t=await getTable(request.params.id,request.params.table,user.id);
      if(!t)return reply.code(404).send({error:'Table not found'});
      if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
      const result=await pool!.query('DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id',[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

  // Server-to-server Data API mutations. API keys must have 'write' permission.
  const writeTable=async(id:string,table:string,auth:string|undefined)=>{
    if(!pool||!validId(id)||!identifier(table)||!auth||!/^Bearer cb_live_[A-Za-z0-9_-]{43}$/.test(auth))return null;
    const hash=createHash('sha256').update(auth.slice(7)).digest('hex');
    const access=await pool.query(`SELECT d.schema_name FROM project_api_keys k
      JOIN project_databases d ON d.project_id=k.project_id
      WHERE k.project_id=$1 AND k.key_hash=$2 AND k.revoked_at IS NULL
        AND 'write'=ANY(k.permissions) LIMIT 1`,[id,hash]);
    if(!access.rowCount)return null;
    const schema=access.rows[0].schema_name as string;
    const columns=await pool.query(`SELECT column_name,data_type FROM information_schema.columns
      WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`,[schema,table]);
    if(!columns.rows.some(c=>c.column_name==='id'&&c.data_type==='uuid'))return null;
    return {schema,columns:columns.rows as {column_name:string;data_type:string}[]};
  };
  server.post<{Params:{id:string;table:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const placeholders=keys.map((_,i)=>'$'+(i+1)).join(',');
      const sql='INSERT INTO '+quoted(t.schema)+'.'+quoted(request.params.table)+' ('+keys.map(quoted).join(',')+') VALUES ('+placeholders+') RETURNING *';
      const result=await pool!.query(sql,keys.map(k=>values[k]));
      return reply.code(201).send({row:result.rows[0]});
    }catch{return reply.code(400).send({error:'Unable to insert record'});}
  });
  server.patch<{Params:{id:string;table:string;rowId:string};Body:{values:Record<string,unknown>}}>('/api/data/:id/:table/:rowId',{schema:mutationSchema},async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const values=request.body.values;
      if(!checkValues(values,t.columns))return reply.code(400).send({error:'Invalid columns or values'});
      const keys=Object.keys(values);
      const setters=keys.map((k,i)=>quoted(k)+'=$'+(i+1)).join(',');
      const sql='UPDATE '+quoted(t.schema)+'.'+quoted(request.params.table)+' SET '+setters+' WHERE "id"=$'+(keys.length+1)+' RETURNING *';
      const result=await pool!.query(sql,[...keys.map(k=>values[k]),request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {row:result.rows[0]};
    }catch{return reply.code(400).send({error:'Unable to update record'});}
  });
  server.delete<{Params:{id:string;table:string;rowId:string}}>('/api/data/:id/:table/:rowId',async(request,reply)=>{
    reply.header('Cache-Control','no-store');
    if(!validId(request.params.rowId))return reply.code(400).send({error:'Invalid record ID'});
    try{
      const t=await writeTable(request.params.id,request.params.table,request.headers.authorization);
      if(!t)return reply.code(403).send({error:'Write access denied or table unavailable'});
      const sql='DELETE FROM '+quoted(t.schema)+'.'+quoted(request.params.table)+' WHERE "id"=$1 RETURNING id';
      const result=await pool!.query(sql,[request.params.rowId]);
      if(!result.rowCount)return reply.code(404).send({error:'Record not found'});
      return {deleted:true};
    }catch{return reply.code(503).send({error:'Unable to delete record'});}
  });

}
