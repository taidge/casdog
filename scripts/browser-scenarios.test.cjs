const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const {scenarios}=require('./browser-scenarios.cjs');

test('missing dependencies, failed setup and optional scenarios are reported independently',async t=>{
  const dir=await fs.mkdtemp(path.join(__dirname,'scenario-test-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const run=scenarios(dir,'oidc,cloud,required');
  await run.prepare('oidc',async()=>{throw Error('fixture setup failed');});
  await run.run('oidc',assert.fail);
  await run.run('mysql',assert.fail,'mysql client unavailable');
  await run.run('required',assert.fail,'required config unavailable');
  assert.equal(await run.run('cloud',async()=>42),42);
  assert.throws(()=>run.finish(),/oidc, required/);
  const rows=(await fs.readFile(path.join(dir,'scenarios.jsonl'),'utf8')).trim().split('\n').map(JSON.parse);
  assert.deepEqual(rows.map(r=>r.status),['failed','skipped','failed','passed']);
  assert.equal(rows[1].reason,'mysql client unavailable');
  assert.equal(rows[2].reason,'required config unavailable');
  assert.throws(()=>scenarios(dir,'absent').finish(),/absent/);
});

test('user fixtures follow encoded cursors and reject repeated pages',async()=>{
  const {allUsers}=require('./browser-scenarios.cjs');
  let pages=0;
  const rows=await allUsers(async (_,url)=>{
    if(!pages++)return {items:[1],next_cursor:'a:b+c'};
    assert.equal(new URL(url,'http://localhost').searchParams.get('cursor'),'a:b+c');
    return {items:[2],next_cursor:null};
  },'owner','token');
  assert.deepEqual(rows,[1,2]);
  await assert.rejects(allUsers(async()=>({items:[],next_cursor:'repeat'}),'owner','token'));
});
