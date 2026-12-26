const { appendFile } = require('node:fs/promises');
const { join } = require('node:path');

function scenarios(artifacts, required = process.env.CASDOG_REQUIRED_SCENARIOS || 'cloud,oidc') {
  const mandatory = new Set(required.split(',').map(name=>name.trim()));
  const failed = [];
  const seen=new Set();
  const setupErrors=new Map();
  return {
    async prepare(name, setup) {
      try {return await setup();}
      catch(error){setupErrors.set(name,error);}
    },
    async run(name, execute, missing) {
      if(seen.has(name))throw Error('Duplicate scenario '+name);
      seen.add(name);
      let result, status='passed', reason;
      try {
        if(setupErrors.has(name))throw setupErrors.get(name);
        if (missing && mandatory.has(name)) throw Error(missing);
        if (missing) {status='skipped';reason=missing;}
        else result=await execute();
      } catch(error) {
        failed.push(name);status='failed';reason=missing||error.name;
        console.error(name,error);
      }
      const record=JSON.stringify({name,status,reason});
      console.log(record);
      await appendFile(join(artifacts,'scenarios.jsonl'),record+'\n');
      return result;
    },
    finish() {
      for(const name of mandatory)if(name&&!seen.has(name))failed.push(name);
      if(failed.length)throw Error('Failed scenarios: '+failed.join(', '));
    }
  };
}
async function allUsers(api,owner,token){
  const rows=[],seen=new Set();
  let cursor;
  do {
    const params=new URLSearchParams({owner,page_size:'100'});
    if(cursor)params.set('cursor',cursor);
    const page=await api('GET','/api/users?'+params,undefined,token);
    if(!Array.isArray(page.items)||seen.has(page.next_cursor))throw Error('Invalid user page');
    rows.push(...page.items);
    cursor=page.next_cursor;
    seen.add(cursor);
  }while(cursor);
  return rows;
}
module.exports={scenarios,allUsers};
