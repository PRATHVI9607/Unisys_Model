const { chromium } = require('playwright');
const assert = require('node:assert/strict');
(async () => {
 const browser = await chromium.launch({headless:true, executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe'});
 const page = await browser.newPage({viewport:{width:1440,height:900}});
 let fixture = {status:'idle',step:'Ready to replay',logs:[]}, starts = 0;
 await page.route('**/api/status', route => route.fulfill({json:fixture}));
 await page.route('**/api/replay', route => { starts++; fixture={status:'running',step:'Waiting for Security event and Fusion decision',elapsed:12,logs:['Waiting for Security event and Fusion decision']}; return route.fulfill({status:202,json:fixture}); });
 await page.goto('http://127.0.0.1:18765/');
 assert.equal(await page.title(), 'KubeHeal Demo Console');
 const links = await page.locator('a[href^="/evidence/"]').evaluateAll(as => as.map(a => a.href));
 assert.equal(links.length,14);
 for(const url of links){const response=await page.request.get(url);assert.equal(response.status(),200, url);}
 await page.locator('#replay').click();
 await page.waitForFunction(() => document.querySelector('#step').textContent.includes('12s elapsed'));
 assert.equal(await page.locator('#replay').isDisabled(),true);
 await page.locator('#replay').click({force:true,timeout:2000}).catch(()=>{});
 assert.equal(starts,1);
 await page.reload();
 await page.waitForFunction(() => document.querySelector('#step').textContent.includes('Waiting for Security event'));
 assert.equal(await page.locator('#replay').isDisabled(),true);
 fixture={status:'failed',step:'Replay failed or cleanup was not verified',elapsed:120,logs:['Runner deadline reached; check the last milestone and cleanup state before retrying.']};
 await page.waitForFunction(() => document.querySelector('#step').textContent.includes('failed'));
 await page.locator('summary').click();
 assert.match(await page.locator('#logs').textContent(),/deadline reached/);
 console.log('PASS: 14 evidence links, fixture start, duplicate click, refresh and failure display');
 await browser.close();
})().catch(e=>{console.error(e);process.exitCode=1});
