const assert = require('node:assert/strict');
const path = require('node:path');

module.exports=async function storage({page,fill,navigate,api,admin,suffix,checks,cloud,context,origin,secretsThatMustNotBeLogged}){
    for(const [kind,label,secret] of [['Azure Blob','azure',cloud.key],['Google Cloud Storage','gcs',JSON.stringify(cloud.serviceAccount)],['MinIO','minio','browser-minio-secret']]){
      const providerName=`browser-${label}-${suffix}`,display=`Browser ${label} storage`;
      secretsThatMustNotBeLogged.push(secret);
      await navigate('Providers','Providers');await page.getByRole('button',{name:'New resource',exact:true}).click();
      await page.getByRole('combobox',{name:'Category',exact:true}).selectOption({label:'Storage'});
      await page.getByRole('combobox',{name:'Type',exact:true}).selectOption({label:kind});
      await fill('Owner','built-in');await fill('Name',providerName);await fill('Display name',display);
      await fill('Client ID / API key',label==='azure'?'browseraccount':'browser-access');await fill('Client secret',secret,true);
      await fill('Bucket / container','browser-fixtures');await fill('Storage region','us-east-1');await fill('Storage path prefix','ui-prefix');
      if(label==='minio')await fill('Endpoint URL / paths',cloud.origin);
      else await fill('Metadata (JSON)',JSON.stringify({storageApiEndpoint:cloud.origin}));
      await page.getByRole('button',{name:'Save resource',exact:true}).click();await page.getByText('Resource saved.',{exact:true}).waitFor();
      await page.getByRole('button',{name:display,exact:true}).click();assert.ok(['','***'].includes(await page.getByLabel('Client secret',{exact:true}).inputValue()));
      await fill('Display name',display+' edited');
      await page.getByRole('button',{name:'Save resource',exact:true}).click();await page.getByText('Resource saved.',{exact:true}).waitFor();
      const filename=`browser-${label}-${suffix}.txt`,payload=Buffer.from(`Real ${kind} browser storage bytes`);
      const upload=await context.request.post(`${origin}/api/upload-resource`,{headers:{Authorization:`Bearer ${admin.token}`},multipart:{owner:'built-in',provider:`built-in/${providerName}`,file:{name:filename,mimeType:'text/plain',buffer:payload}}});
      assert.ok(upload.ok(),await upload.text());
      const resource=(await api('GET','/api/resources',undefined,admin.token)).data.find(value=>value.file_name===filename);assert.ok(resource);
      await navigate('Resources','Resources');await fill('Filter resources',resource.name);await page.getByRole('button',{name:resource.name,exact:true}).click();
      const freshResponse=page.waitForResponse(response=>response.url().includes(`/api/resource-url/${resource.id}`));
      await page.getByRole('button',{name:'Get fresh resource URL',exact:true}).click();const fresh=await(await freshResponse).json();assert.ok(fresh.url);assert.equal(fresh.access,label==='minio'?'proxy':'signed');
      const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download selected resource',exact:true}).click()]);
      const downloaded=await download.createReadStream();const chunks=[];for await(const chunk of downloaded)chunks.push(chunk);assert.deepEqual(Buffer.concat(chunks),payload);
      await page.getByRole('button',{name:'Delete selected resource',exact:true}).click();await page.getByText('Resource deleted.',{exact:true}).waitFor();
      assert.ok(!(await api('GET','/api/resources',undefined,admin.token)).data.some(value=>value.id===resource.id));
      checks.push(`${kind} provider saves through the UI without exposing or clearing credentials; real upload, fresh access URL, bearer-backed browser download and durable object deletion requests succeed`);
    }
};
