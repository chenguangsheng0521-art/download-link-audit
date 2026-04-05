#!/usr/bin/env node
import fs from 'fs';
import { chromium } from 'playwright';

const args = process.argv.slice(2);
const idx = args.indexOf('--url-file');
if (idx === -1 || !args[idx+1]) {
  console.error('Usage: node audit_links.mjs --url-file <file> [--out-file result.json]');
  process.exit(1);
}
const file = args[idx+1];
const outIdx = args.indexOf('--out-file');
const outFile = outIdx >= 0 ? args[outIdx+1] : '';
const timeoutMs = Number(process.env.DLA_TIMEOUT_MS || 20000);
const workers = Number(process.env.DLA_MAX_WORKERS || 6);

const raw = fs.readFileSync(file, 'utf-8');
const urls = raw.split(/\s+/).map(s=>s.trim()).filter(Boolean);

const ANDROID_RE = /(android|apk|安卓|download android|下载安装|立即下载|app下载|下载app)/i;
const IOS_RE = /(ios|iphone|ipad|ipa|plist|itms-services|testflight|苹果|蘋果|download ios)/i;
const STRONG_HINT_RE = /(下载|立即|安装|install|download|app|ipa|apk|testflight|itms-services|企业签|轻触安装)/i;

function classifyLinks(links){
  const a=[]; const i=[];
  for (const l of links){
    const c = `${l.text} ${l.href} ${l.onclick} ${l.title || ''} ${l.aria || ''}`;
    const hasStrong = STRONG_HINT_RE.test(c);
    if (ANDROID_RE.test(c) || /\.apk/i.test(l.href||'')) a.push({ ...l, strong: hasStrong });
    if (IOS_RE.test(c) || /\.(ipa|plist)/i.test(l.href||'') || /itms-services/i.test(l.href||'')) i.push({ ...l, strong: hasStrong });
  }
  return {
    a: a.sort((x,y)=>Number(y.strong)-Number(x.strong)),
    i: i.sort((x,y)=>Number(y.strong)-Number(x.strong)),
  };
}

async function probe(context, candidates){
  for (const c of candidates.slice(0,8)){
    const href = c.href || '';
    if (!/^https?:/i.test(href)) continue;
    try {
      const r = await context.request.get(href, { timeout: 15000, maxRedirects: 8 });
      if (r.status() < 400) return 'OK';
    } catch {}
  }
  return null;
}

async function clickTrace(page, candidates, kind){
  const sel = 'a,button,[onclick],[role="button"],[data-href]';
  const maxTry = Math.min(6, candidates.length);
  for (let i = 0; i < maxTry; i++) {
    const c = candidates[i];
    const idx = c.idx;
    if (idx == null || idx < 0) continue;

    const hit = { req:false, nav:false, popup:false, download:false };
    const reqHandler = req => {
      const u = req.url().toLowerCase();
      if (kind === 'android' && (u.includes('.apk') || u.includes('android') || u.includes('download'))) hit.req = true;
      if (kind === 'ios' && (u.includes('.ipa') || u.includes('.plist') || u.includes('itms-services') || u.includes('testflight'))) hit.req = true;
    };
    page.on('request', reqHandler);

    try {
      const before = page.url();
      const popupPromise = page.waitForEvent('popup', { timeout: 1800 }).then(()=>true).catch(()=>false);
      const downloadPromise = page.waitForEvent('download', { timeout: 1800 }).then(()=>true).catch(()=>false);

      const el = page.locator(sel).nth(idx);
      await el.scrollIntoViewIfNeeded({ timeout: 1200 }).catch(()=>{});
      await el.click({ timeout: 1800, force: true }).catch(()=>{});
      await page.waitForTimeout(1400);

      const popup = await popupPromise;
      const dled = await downloadPromise;
      if (popup) hit.popup = true;
      if (dled) hit.download = true;
      if (page.url() !== before) hit.nav = true;

      if (hit.req || hit.nav || hit.popup || hit.download) {
        page.off('request', reqHandler);
        return 'OK';
      }
    } catch {}

    page.off('request', reqHandler);
  }
  return null;
}

function looksBlockedByBrowser(text, title, finalUrl){
  const blob = `${title || ''}\n${text || ''}\n${finalUrl || ''}`.toLowerCase();
  return [
    'dangerous site',
    'deceptive site ahead',
    'suspected phishing site',
    'malware',
    'virus',
    '安全风险',
    '危险网站',
    '恶意网站',
    '欺诈网站',
    '检测到病毒',
    '包含恶意软件',
    'safebrowsing',
    'chrome-error://chromewebdata/'
  ].some(x => blob.includes(x));
}

async function check(context, url){
  const page = await context.newPage();
  const net = { apk:false, ios:false };
  page.on('request', req => {
    const u = req.url().toLowerCase();
    if (u.includes('.apk')) net.apk=true;
    if (u.includes('.ipa') || u.includes('.plist') || u.includes('itms-services')) net.ios=true;
  });

  let siteOk=false, status=null, android='NO_LINK', ios='NO_LINK', blockedByBrowser=false;
  try {
    const resp = await page.goto(url, { waitUntil:'domcontentloaded', timeout: timeoutMs });
    status = resp?.status() ?? null;
    await page.waitForTimeout(1200);

    const title = await page.title().catch(() => '');
    const text = await page.locator('body').innerText().catch(() => '');
    const finalUrl = page.url();
    blockedByBrowser = looksBlockedByBrowser(text, title, finalUrl);
    siteOk = !!status && status < 400 && !blockedByBrowser;

    const links = await page.evaluate(() => {
      const out=[];
      const els = Array.from(document.querySelectorAll('a,button,[onclick],[role="button"],[data-href]'));
      els.forEach((el, idx) => {
        out.push({
          idx,
          text: (el.innerText || el.textContent || '').trim(),
          href: el.getAttribute('href') || '',
          onclick: el.getAttribute('onclick') || '',
          title: el.getAttribute('title') || '',
          aria: el.getAttribute('aria-label') || ''
        });
      });
      return out;
    });

    const {a,i} = classifyLinks(links);
    const ap = await probe(context, a);
    const ip = await probe(context, i);
    const ac = ap === 'OK' ? 'OK' : await clickTrace(page, a, 'android');
    const ic = ip === 'OK' ? 'OK' : await clickTrace(page, i, 'ios');

    if (ap === 'OK' || ac === 'OK' || net.apk) android='OK';
    else if (a.some(x => x.strong)) android='HAS_BTN_BUT_FAIL';

    if (ip === 'OK' || ic === 'OK' || net.ios) ios='OK';
    else if (i.some(x => x.strong)) ios='HAS_BTN_BUT_FAIL';
  } catch {}

  await page.close();
  return { url, siteOk, status, android, ios, blockedByBrowser };
}

const browser = await chromium.launch({ headless:true });
const context = await browser.newContext({ ignoreHTTPSErrors:true });

const results=[];
let ptr=0;
async function worker(){
  while (true){
    const i = ptr++; if (i >= urls.length) break;
    results.push(await check(context, urls[i]));
  }
}
await Promise.all(Array.from({length: workers}, worker));
await browser.close();

results.sort((a,b)=>urls.indexOf(a.url)-urls.indexOf(b.url));
const summary = {
  total: results.length,
  site_ok: results.filter(x=>x.siteOk).length,
  site_fail: results.filter(x=>!x.siteOk).length,
  android_ok: results.filter(x=>x.android==='OK').length,
  android_btn_fail: results.filter(x=>x.android==='HAS_BTN_BUT_FAIL').length,
  android_no_link: results.filter(x=>x.android==='NO_LINK').length,
  ios_ok: results.filter(x=>x.ios==='OK').length,
  ios_btn_fail: results.filter(x=>x.ios==='HAS_BTN_BUT_FAIL').length,
  ios_no_link: results.filter(x=>x.ios==='NO_LINK').length,
};
const samples = results.filter(r=>!r.siteOk || r.android!=='OK' || r.ios!=='OK').slice(0,30);
const payload = { summary, results, samples };
if (outFile) {
  fs.writeFileSync(outFile, JSON.stringify(payload, null, 2), 'utf-8');
  console.log(`result: ${outFile}`);
}
console.log(JSON.stringify(payload, null, 2));
