const {allUsers}=require('./browser-scenarios.cjs');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const crypto = require('node:crypto');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

async function checkMysqlDirectory({page,navigate,fill,api,admin,checks,suffix,secrets}) {
  const configPath=process.env.CASDOG_TEST_MYSQL_CONFIG;
  assert.ok(configPath,'CASDOG_TEST_MYSQL_CONFIG is required for the MySQL scenario');
  const config=JSON.parse(await fs.readFile(configPath,'utf8'));
  assert.equal(config.host,'127.0.0.1');const port=Number(config.port);
  assert.ok(Number.isInteger(port)&&port>0&&port<=65535,'Invalid fixture port');
  const client=config.client || path.join(config.bin || '',process.platform==='win32'?'mariadb.exe':'mariadb');
  const database='browser_'+crypto.randomBytes(8).toString('hex');
  const username='browser_'+crypto.randomBytes(8).toString('hex');
  const password=crypto.randomBytes(24).toString('hex');secrets.push(password,config.password);
  const sql=(query)=>{try{return execFileSync(client,['--host=127.0.0.1','--port='+port,'--user='+config.user,'--batch','--skip-column-names','--execute',query],{env:{...process.env,MYSQL_PWD:config.password},encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();}catch{throw new Error('Isolated MariaDB browser fixture command failed');}};
  const name='browser-mysql-'+suffix,remoteId='mysql-'+suffix,remoteName='mysql_user_'+suffix;
  assert.match(remoteId,/^[a-zA-Z0-9_-]+$/);assert.match(remoteName,/^[a-zA-Z0-9_-]+$/);
  const save=async()=>{const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/syncers'&&r.request().method()==='POST');await page.getByRole('button',{name:'Save resource',exact:true}).click();const result=await response;assert.ok(result.ok(),await result.text());await page.getByText('Resource saved.',{exact:true}).waitFor();return result.json();};
  const run=async(success=true)=>{const response=page.waitForResponse(r=>/\/api\/syncers\/[^/]+\/run$/.test(new URL(r.url()).pathname));await page.getByRole('button',{name:'Run selected syncer',exact:true}).click();const result=await response;assert.ok(result.ok(),await result.text());const body=await result.json();assert.equal(body.status,success?'ok':'error',JSON.stringify(body));await page.getByText(success?'Synchronization completed.':body.msg,{exact:false}).waitFor();return body;};
  try {
    sql(`CREATE DATABASE ${database} CHARACTER SET utf8mb4 COLLATE utf8mb4_bin; CREATE USER '${username}'@'127.0.0.1' IDENTIFIED BY '${password}'; GRANT SELECT,INSERT,UPDATE,DELETE ON ${database}.* TO '${username}'@'127.0.0.1'; CREATE TABLE ${database}.accounts(id VARCHAR(80) NOT NULL PRIMARY KEY,username VARCHAR(100) NOT NULL,display_name VARCHAR(100) NOT NULL) ENGINE=InnoDB; INSERT INTO ${database}.accounts VALUES('${remoteId}','${remoteName}','MySQL browser source')`);
    await navigate('Syncers','Syncers');await page.getByRole('button',{name:'New resource',exact:true}).click();
    await page.getByRole('combobox',{name:'Database type',exact:true}).selectOption({label:'MariaDB'});
    await page.getByRole('combobox',{name:'SSL mode',exact:true}).selectOption({label:'Disable'});
    await fill('Owner','built-in');await fill('Name',name);await fill('Organization','built-in');await fill('Host','127.0.0.1');await fill('Port',String(port));await fill('Username',username);await fill('Password',password,true);await fill('Database',database);await fill('Table','accounts');
    await fill('Field mappings (JSON array)',JSON.stringify([{name:'id',type:'varchar',casdoor_name:'Id',is_key:true},{name:'username',type:'varchar',casdoor_name:'Name'},{name:'display_name',type:'varchar',casdoor_name:'DisplayName'}]));
    await page.getByRole('checkbox',{name:'Read external source only',exact:true}).uncheck();
    const syncer=await save();await page.getByRole('button',{name,exact:true}).click();
    await run(false);assert.equal(sql(`SELECT display_name FROM ${database}.accounts WHERE id='${remoteId}'`),'MySQL browser source');
    await page.getByRole('button',{name:'Load directory network approval',exact:true}).click();await page.getByText('Targets: mysql://127.0.0.1:'+port,{exact:false}).waitFor();
    await page.getByRole('button',{name:'Approve private directory endpoints',exact:true}).click();await page.getByText('Private directory endpoints approved.',{exact:true}).waitFor();
    await run();const users=await allUsers(api,'built-in',admin.token);const account=users.find(user=>user.external_id===remoteId);assert.ok(account);assert.equal(account.display_name,'MySQL browser source');
    const masked=await api('GET',`/api/syncers/${syncer.id}`,undefined,admin.token);assert.equal(masked.password,'***');
    await api('PUT',`/api/users/${account.id}`,{display_name:'MySQL browser local edit'},admin.token);await run();assert.equal(sql(`SELECT display_name FROM ${database}.accounts WHERE id='${remoteId}'`),'MySQL browser local edit');
    checks.push('MariaDB source configured through Glory rejects unapproved loopback, then imports through real InnoDB and writes a local profile edit back with durable reconciliation and masked credentials');
    await page.getByRole('button',{name:'Revoke directory network approval',exact:true}).click();await page.getByText('Private directory network approval revoked.',{exact:true}).waitFor();
    sql(`UPDATE ${database}.accounts SET display_name='Unapproved remote change' WHERE id='${remoteId}'`);await run(false);const retained=await api('GET',`/api/users/${account.id}`,undefined,admin.token);assert.equal(retained.display_name,'MySQL browser local edit');
    checks.push('Revoking MySQL private-network approval makes the real browser run report failure and prevents a changed remote profile from being imported');
  } finally {
    sql(`DROP DATABASE IF EXISTS ${database}; DROP USER IF EXISTS '${username}'@'127.0.0.1'`);
  }
}
module.exports={checkMysqlDirectory};
