const {chromium}=require('playwright');const assert=require('node:assert/strict');
(async()=>{const b=await chromium.launch({headless:true,executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe'});const p=await b.newPage();let s={status:'idle',step:'Ready',logs:[]},calls=[];
await p.route('**/api/status',r=>r.fulfill({json:s}));
await p.route('**/api/actions/*',r=>{const action=r.request().url().split('/').pop();calls.push(action);s={status:'complete',step:'Scenario completed',result:{summary:'Fixture '+action},logs:[]};return r.fulfill({status:202,json:s})});
await p.route('**/api/replay',r=>{calls.push('replay');s={status:'complete',step:'Replay complete',result:{summary:'Fixture replay'},logs:[]};return r.fulfill({status:202,json:s})});
await p.goto('http://127.0.0.1:18765/');for(const id of ['status','drift','reset','metrics','autoscaling','f6','f7']){await p.locator(`button[data-action="${id}"]`).click();await p.waitForFunction(id=>document.querySelector('#result').textContent==='Fixture '+id,id);}
await p.locator('#replay').click();await p.waitForFunction(()=>document.querySelector('#result').textContent==='Fixture replay');assert.deepEqual(calls,['status','drift','reset','metrics','autoscaling','f6','f7','replay']);
const links=await p.locator('a[href^="/evidence/"]').evaluateAll(a=>a.map(x=>x.href));for(const u of links){const r=await p.request.get(u);assert.equal(r.status(),200,u)}
console.log('PASS: all eight scenario controls via fixtures and '+links.length+' evidence links');await b.close()})().catch(e=>{console.error(e);process.exitCode=1});
