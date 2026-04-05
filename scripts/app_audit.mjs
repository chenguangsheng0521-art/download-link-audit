#!/usr/bin/env node
/**
 * app_audit.mjs
 * 目标：兼顾速度和准确率，避免 Android / iOS 检测互相污染。
 * 原则：单文件、最小改动、保留现有日志/timings/fast 模式。
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { chromium } from 'playwright';
import ExcelJS from 'exceljs';

function arg(name, fallback = undefined) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

function hasFlag(name) {
  return process.argv.includes(name);
}

const FAST_MODE = hasFlag('--fast') || process.env.FAST_MODE === '1';
const VERBOSE_LOG = hasFlag('--verbose') || process.env.VERBOSE_LOG === '1';
const DISABLE_SAFEBROWSING = hasFlag('--no-safebrowsing') || process.env.DISABLE_SAFEBROWSING === '1' || FAST_MODE;
const DISABLE_XLSX = hasFlag('--no-xlsx') || process.env.DISABLE_XLSX === '1';
const DISABLE_MARKDOWN = hasFlag('--no-markdown') || process.env.DISABLE_MARKDOWN === '1' || FAST_MODE;

const PAGE_TIMEOUT = Number(process.env.DLA_TIMEOUT_MS || (FAST_MODE ? 12000 : 15000));
const PROBE_TIMEOUT = Number(process.env.DLA_PROBE_TIMEOUT_MS || (FAST_MODE ? 4000 : 8000));
const CLICK_WAIT_MS = Number(process.env.DLA_CLICK_WAIT_MS || (FAST_MODE ? 700 : 1200));
const SHORT_SETTLE_MS = Number(process.env.DLA_SHORT_SETTLE_MS || (FAST_MODE ? 300 : 600));
const LOADSTATE_TIMEOUT = Number(process.env.DLA_LOADSTATE_TIMEOUT_MS || (FAST_MODE ? 800 : 1500));
const MAX_WORKERS = Number(process.env.DLA_MAX_WORKERS || (FAST_MODE ? 8 : 6));
const PER_URL_TIMEOUT_MS = Number(process.env.DLA_PER_URL_TIMEOUT_MS || (FAST_MODE ? 22000 : 27000));
const SAFE_BROWSING_KEY = process.env.SAFEBROWSING_API_KEY || '';
const PROBE_CANDIDATE_LIMIT = FAST_MODE ? 2 : 3;
const CLICK_CANDIDATE_LIMIT = FAST_MODE ? 2 : 2;

const ANDROID_RE = /android|apk|google\s*play|立即下载|安卓下载|android download|download for android/i;
const IOS_RE = /ios|iphone|ipad|app\s*store|testflight|苹果下载|ios下载|download for ios|plist|itms-services|install app|install pwa|add to home screen|home screen|添加到主屏幕|加入主屏幕|安装到桌面|open in safari|safari 打开|web app/i;
const ANDROID_STRUCT_RE = /(^|\s|#)(android)(\s|$)|apk/i;
const IOS_STRUCT_RE = /(^|\s|#)(iphone|ios)(\s|$)|pwa/i;
const ANDROID_IMG_RE = /android|apk/i;
const IOS_IMG_RE = /ios|iphone|apple/i;

const BROWSER_BLOCK_RE = /deceptive site ahead|dangerous site|suspected phishing site|malware ahead|attackers might be trying|chrome-error:\/\/chromewebdata|网站含有恶意软件|危险网站|欺诈网站|攻击者可能会试图|此网站可能包含恶意软件|安全警告/i;
const ANDROID_SUCCESS_RE = /\.apk(\?|#|$)|application\/vnd\.android\.package-archive|application\/octet-stream|octet-stream/i;
const IOS_STORE_RE = /itunes\.apple\.com|apps\.apple\.com|testflight\.apple\.com|itms-services:|\.plist(\?|#|$)|app store/i;
const INSTALL_TEXT_RE = /add to home screen|home screen|添加到主屏幕|加入主屏幕|安装到桌面|safari 打开|open in safari|share button|share menu|install app|install pwa|web app/i;

function nowMs() {
  return Date.now();
}

function uniq(arr) {
  return [...new Set(arr.filter(Boolean))];
}

function toAbs(base, maybeUrl) {
  if (!maybeUrl) return null;
  try {
    return new URL(maybeUrl, base).toString();
  } catch {
    return null;
  }
}

async function ensureDir(p) {
  await fs.mkdir(p, { recursive: true });
}

function sanitizeFilename(s) {
  return String(s || 'x').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 120);
}

function normStatus(status) {
  return Number.isFinite(status) ? status : null;
}

function logBatch(msg) {
  console.log(`[batch] ${msg}`);
}

function logStep(step, index, total, msg = '') {
  const suffix = msg ? ` ${msg}` : '';
  console.log(`[${step}] [${index}/${total}]${suffix}`);
}

async function readUrls() {
  const directUrl = arg('--url');
  if (directUrl) return [directUrl];
  const urlFile = arg('--url-file');
  if (!urlFile) throw new Error('请提供 --url 或 --url-file');
  const txt = await fs.readFile(urlFile, 'utf8');
  return uniq(txt.split(/\r?\n/).map((s) => s.trim()).filter(Boolean));
}

async function shortSettle(page) {
  await page.waitForLoadState('networkidle', { timeout: LOADSTATE_TIMEOUT }).catch(() => {});
  await page.waitForTimeout(SHORT_SETTLE_MS).catch(() => {});
}

async function safeBrowsingCheck(url) {
  if (DISABLE_SAFEBROWSING || !SAFE_BROWSING_KEY) {
    return { enabled: false, matched: false, reason: DISABLE_SAFEBROWSING ? 'disabled' : 'no_api_key' };
  }
  const body = {
    client: { clientId: 'app-audit', clientVersion: '1.0.0' },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: [{ url }],
    },
  };
  try {
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(SAFE_BROWSING_KEY)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    const json = await res.json().catch(() => ({}));
    const matches = Array.isArray(json.matches) ? json.matches : [];
    return { enabled: true, matched: matches.length > 0, reason: matches.length > 0 ? 'matched' : 'clean', matches };
  } catch (e) {
    return { enabled: true, matched: false, reason: `api_error:${e?.message || 'unknown'}` };
  }
}

async function collectCandidates(page, type) {
  const re = type === 'android' ? ANDROID_RE : IOS_RE;
  const structRe = type === 'android' ? ANDROID_STRUCT_RE : IOS_STRUCT_RE;
  const imgRe = type === 'android' ? ANDROID_IMG_RE : IOS_IMG_RE;
  const base = page.url();

  const items = await page.evaluate(({ reSource, reFlags, structSource, structFlags, imgSource, imgFlags }) => {
    const re = new RegExp(reSource, reFlags);
    const structRe = new RegExp(structSource, structFlags);
    const imgRe = new RegExp(imgSource, imgFlags);
    const out = [];

    function nearestClickable(el) {
      if (!el) return null;
      return el.closest('a,button,[role="button"],[onclick],[data-href],[data-url]') || el;
    }

    function buildWhy(el) {
      const href = el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url') || '';
      const id = el.id || '';
      const src = el.getAttribute('src') || '';
      const text = [
        el.innerText || el.textContent || '',
        el.getAttribute('aria-label') || '',
        el.getAttribute('title') || '',
        el.getAttribute('alt') || '',
        href,
        id,
        src,
      ].join(' ');
      const why = [];
      if (structRe.test(`${id} ${href}`)) why.push('struct');
      if (imgRe.test(src)) why.push('image');
      if (re.test(text)) why.push('text');
      return why;
    }

    function push(rawEl, index) {
      const clickable = nearestClickable(rawEl);
      if (!clickable) return;
      const why = buildWhy(rawEl);
      if (!why.length) return;
      const parentHref = clickable.getAttribute('href') || clickable.getAttribute('data-href') || clickable.getAttribute('data-url') || '';
      const parentId = clickable.id || '';
      const parentTag = clickable.tagName || '';
      const text = (clickable.innerText || clickable.textContent || '').trim();
      const aria = (clickable.getAttribute('aria-label') || '').trim();
      const title = (clickable.getAttribute('title') || '').trim();
      const href = rawEl.getAttribute('href') || rawEl.getAttribute('data-href') || rawEl.getAttribute('data-url') || '';
      const dataHref = rawEl.getAttribute('data-href') || '';
      const dataUrl = rawEl.getAttribute('data-url') || '';
      const onclick = clickable.getAttribute('onclick') || rawEl.getAttribute('onclick') || '';
      const cls = clickable.className || rawEl.className || '';
      const id = rawEl.id || clickable.id || '';
      const src = rawEl.getAttribute?.('src') || clickable.getAttribute('src') || '';
      out.push({
        index,
        tag: clickable.tagName,
        text,
        aria,
        title,
        href: href || parentHref,
        dataHref,
        dataUrl,
        onclick,
        cls,
        id,
        src,
        why,
        parentHref,
        parentId,
        parentTag,
      });
    }

    const all = Array.from(document.querySelectorAll('a,button,[role="button"],[onclick],[data-href],[data-url],div,span,img'));
    all.forEach((el, index) => {
      const href = el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url') || '';
      const src = el.getAttribute('src') || '';
      const blob = [
        el.innerText || el.textContent || '',
        el.getAttribute('aria-label') || '',
        el.getAttribute('title') || '',
        el.getAttribute('alt') || '',
        href,
        el.id || '',
        el.className || '',
        el.getAttribute('onclick') || '',
        src,
      ].join(' ');
      if (structRe.test(`${el.id || ''} ${href}`) || imgRe.test(src) || re.test(blob)) push(el, index);
    });

    return out;
  }, {
    reSource: re.source,
    reFlags: re.flags,
    structSource: structRe.source,
    structFlags: structRe.flags,
    imgSource: imgRe.source,
    imgFlags: imgRe.flags,
  });

  return items.map((x) => {
    const rawHref = x.href || x.dataHref || x.dataUrl || '';
    const whySet = Array.isArray(x.why) ? x.why : [];
    const structScore = whySet.includes('struct') ? 100 : 0;
    const imageScore = whySet.includes('image') ? 50 : 0;
    const textScore = whySet.includes('text') ? 20 : 0;
    return {
      ...x,
      rawHref,
      absHref: toAbs(base, rawHref),
      absParentHref: toAbs(base, x.parentHref),
      score: structScore + imageScore + textScore + (x.text ? 3 : 0) + (x.aria ? 2 : 0) + (x.title ? 1 : 0) + (rawHref ? 4 : 0),
      matchedBy: whySet.join('+') || 'unknown',
    };
  }).sort((a, b) => b.score - a.score).slice(0, PROBE_CANDIDATE_LIMIT);
}

async function probe(context, url, type) {
  if (!url) return { ok: false, mode: 'UNKNOWN', reason: 'no_url', finalUrl: null, status: null };
  try {
    const req = await context.request.get(url, { timeout: PROBE_TIMEOUT, maxRedirects: 4, failOnStatusCode: false });
    const headers = await req.allHeaders();
    const finalUrl = req.url();
    const status = req.status();
    const contentType = headers['content-type'] || '';
    const contentDisposition = headers['content-disposition'] || '';
    const bodyHint = [finalUrl, contentType, contentDisposition].join(' ');
    let ok = false;
    let mode = 'UNKNOWN';
    if (type === 'android') {
      if (ANDROID_SUCCESS_RE.test(bodyHint)) { ok = true; mode = 'APK'; }
    } else {
      if (IOS_STORE_RE.test(bodyHint)) { ok = true; mode = 'STORE'; }
      else if (/\/pwa(\b|\/|\?|#)/i.test(finalUrl || '')) { ok = false; mode = 'PWA_CANDIDATE'; }
    }
    return { ok, mode, status, finalUrl, contentType, contentDisposition, reason: ok ? 'probe_matched' : 'probe_unmatched' };
  } catch (e) {
    return { ok: false, mode: 'UNKNOWN', reason: `probe_error:${e?.message || 'unknown'}`, finalUrl: null, status: null };
  }
}

async function detectPwaEvidence(page) {
  try {
    return await page.evaluate(({ installTextSource, installTextFlags }) => {
      const installTextRe = new RegExp(installTextSource, installTextFlags);
      const manifest = !!document.querySelector('link[rel="manifest"]');
      const appleMobileWebAppCapable = !!document.querySelector('meta[name="apple-mobile-web-app-capable"],meta[name="mobile-web-app-capable"]');
      const appleTouchIcon = !!document.querySelector('link[rel="apple-touch-icon"],link[rel="apple-touch-startup-image"]');
      const statusBarStyle = !!document.querySelector('meta[name="apple-mobile-web-app-status-bar-style"]');
      const htmlText = (document.body?.innerText || document.documentElement?.innerText || '').slice(0, 16000);
      const installText = installTextRe.test(htmlText);
      const standaloneHints = !!window.matchMedia?.('(display-mode: standalone)').matches || statusBarStyle;
      const serviceWorkerHint = typeof navigator !== 'undefined' && 'serviceWorker' in navigator;
      let score = 0;
      if (manifest) score += 2;
      if (appleMobileWebAppCapable) score += 1;
      if (appleTouchIcon) score += 1;
      if (installText) score += 2;
      if (standaloneHints) score += 1;
      if (serviceWorkerHint) score += 1;
      return { manifest, appleMobileWebAppCapable, appleTouchIcon, installText, standaloneHints, serviceWorkerHint, statusBarStyle, score };
    }, { installTextSource: INSTALL_TEXT_RE.source, installTextFlags: INSTALL_TEXT_RE.flags });
  } catch (e) {
    return { manifest: false, appleMobileWebAppCapable: false, appleTouchIcon: false, installText: false, standaloneHints: false, serviceWorkerHint: false, statusBarStyle: false, score: 0, error: e?.message || 'unknown' };
  }
}

function looksBlockedByBrowserPage(finalUrl, html, text, title = '') {
  const blob = `${title || ''}\n${finalUrl || ''}\n${html || ''}\n${text || ''}`.toLowerCase();
  return BROWSER_BLOCK_RE.test(blob);
}

async function clickTrace(page, candidate, type) {
  const detail = {
    ok: false,
    mode: 'UNKNOWN',
    reason: 'no_evidence',
    requestUrl: null,
    popupUrl: null,
    navUrl: null,
    savedPath: null,
    finalPageUrl: null,
  };

  let matchedRequest = null;
  let matchedResponse = null;
  let popup = null;
  let navUrl = null;

  const onRequest = (req) => {
    const u = req.url();
    if (type === 'android') {
      if (ANDROID_SUCCESS_RE.test(u)) matchedRequest = u;
    } else {
      if (IOS_STORE_RE.test(u)) matchedRequest = u;
      else if (/\/pwa(\b|\/|\?|#)/i.test(u)) {
        matchedRequest = u;
        if (!detail.ok) {
          detail.mode = 'PWA_CANDIDATE';
          detail.reason = 'request_pwa_url';
        }
      }
    }
  };

  const onResponse = async (res) => {
    const u = res.url();
    const headers = await res.allHeaders().catch(() => ({}));
    const ct = headers['content-type'] || '';
    const cd = headers['content-disposition'] || '';
    const blob = [u, ct, cd].join(' ');
    if (type === 'android') {
      if (ANDROID_SUCCESS_RE.test(blob)) matchedResponse = u;
    } else {
      if (IOS_STORE_RE.test(blob)) matchedResponse = u;
      else if (/\/pwa(\b|\/|\?|#)/i.test(u)) {
        matchedResponse = u;
        if (!detail.ok) {
          detail.mode = 'PWA_CANDIDATE';
          detail.reason = 'response_pwa_url';
        }
      }
    }
  };

  const onFrameNav = (frame) => {
    if (frame === page.mainFrame()) navUrl = frame.url();
  };

  page.on('request', onRequest);
  page.on('response', onResponse);
  page.on('framenavigated', onFrameNav);

  try {
    const popupPromise = page.waitForEvent('popup', { timeout: CLICK_WAIT_MS }).catch(() => null);

    const selectors = [];
    if (candidate.href) selectors.push(`a[href="${candidate.href}"]`);
    if (candidate.dataHref) selectors.push(`[data-href="${candidate.dataHref}"]`);
    if (candidate.dataUrl) selectors.push(`[data-url="${candidate.dataUrl}"]`);
    if (candidate.absHref) selectors.push(`a[href="${candidate.absHref}"]`);
    if (candidate.parentHref) selectors.push(`a[href="${candidate.parentHref}"]`);
    if (candidate.absParentHref) selectors.push(`a[href="${candidate.absParentHref}"]`);
    if (candidate.parentId) selectors.push(`#${candidate.parentId}`);

    let clicked = false;
    for (const sel of uniq(selectors)) {
      const locator = page.locator(sel).first();
      const visible = await locator.isVisible().catch(() => false);
      if (visible) {
        await locator.click({ timeout: Math.min(4000, CLICK_WAIT_MS * 3), force: true }).catch(() => {});
        clicked = true;
        break;
      }
    }

    if (!clicked && candidate.text) {
      const locator = page.locator('a,button,[role="button"],[onclick],[data-href],[data-url]').filter({ hasText: candidate.text }).first();
      const visible = await locator.isVisible().catch(() => false);
      if (visible) {
        await locator.click({ timeout: Math.min(4000, CLICK_WAIT_MS * 3), force: true }).catch(() => {});
        clicked = true;
      }
    }

    if (!clicked) {
      await page.evaluate((c) => {
        const all = Array.from(document.querySelectorAll('a,button,[role="button"],[onclick],[data-href],[data-url]'));
        const hit = all.find((el) => {
          const txt = (el.innerText || el.textContent || '').trim();
          const href = el.getAttribute('href') || '';
          const dataHref = el.getAttribute('data-href') || '';
          const dataUrl = el.getAttribute('data-url') || '';
          return (
            (c.text && txt === c.text) ||
            (c.href && href === c.href) ||
            (c.parentHref && href === c.parentHref) ||
            (c.dataHref && dataHref === c.dataHref) ||
            (c.dataUrl && dataUrl === c.dataUrl)
          );
        });
        if (hit) hit.click();
      }, candidate).catch(() => {});
    }

    popup = await popupPromise;
    await page.waitForTimeout(CLICK_WAIT_MS);

    if (popup) {
      detail.popupUrl = popup.url();
      if (type === 'ios' && IOS_STORE_RE.test(detail.popupUrl || '')) {
        detail.ok = true;
        detail.mode = 'STORE';
        detail.reason = 'popup_store_url';
      } else if (type === 'ios' && /\/pwa(\b|\/|\?|#)/i.test(detail.popupUrl || '')) {
        detail.mode = 'PWA_CANDIDATE';
        detail.reason = 'popup_pwa_url';
      }
    }

    if (!detail.ok && matchedResponse) {
      if (type === 'android') {
        detail.ok = true;
        detail.mode = 'APK';
        detail.reason = 'matched_response';
      } else if (IOS_STORE_RE.test(matchedResponse)) {
        detail.ok = true;
        detail.mode = 'STORE';
        detail.reason = 'matched_response';
      }
      detail.requestUrl = matchedResponse;
    } else if (!detail.ok && matchedRequest) {
      if (type === 'android') {
        detail.ok = true;
        detail.mode = 'APK';
        detail.reason = 'matched_request';
      } else if (IOS_STORE_RE.test(matchedRequest)) {
        detail.ok = true;
        detail.mode = 'STORE';
        detail.reason = 'matched_request';
      }
      detail.requestUrl = matchedRequest;
    }

    if (!detail.ok && navUrl && type === 'ios' && IOS_STORE_RE.test(navUrl)) {
      detail.ok = true;
      detail.mode = 'STORE';
      detail.reason = 'nav_store_url';
    } else if (!detail.ok && navUrl && type === 'ios' && /\/pwa(\b|\/|\?|#)/i.test(navUrl)) {
      detail.mode = 'PWA_CANDIDATE';
      detail.reason = 'nav_pwa_url';
    }

    detail.navUrl = navUrl;
    detail.finalPageUrl = page.url();

    if (!detail.ok && type === 'ios') {
      const pwaEvidence = await detectPwaEvidence(page);
      detail.pwaEvidence = pwaEvidence;
      if ((pwaEvidence?.score || 0) >= 2) {
        detail.ok = true;
        detail.mode = 'PWA';
        detail.reason = 'pwa_install_evidence';
      }
    }
  } finally {
    page.off('request', onRequest);
    page.off('response', onResponse);
    page.off('framenavigated', onFrameNav);
  }

  return detail;
}

function createTimeoutResult(url) {
  return {
    url,
    status: 'TIMEOUT',
    httpStatus: null,
    pageState: 'TIMEOUT',
    downloadState: 'UNKNOWN',
    siteOk: false,
    blockedByBrowser: false,
    blockedBySafeBrowsingApi: false,
    blockedReason: null,
    finalUrl: null,
    error: 'per_url_timeout',
    android: { state: 'NO_LINK', mode: 'UNKNOWN', reason: 'timeout', href: null, probe: null, click: null, chosenCandidateIndex: -1, candidateAttempts: 0 },
    ios: { state: 'NO_LINK', mode: 'UNKNOWN', reason: 'timeout', href: null, probe: null, click: null, pwaEvidence: null, chosenCandidateIndex: -1, candidateAttempts: 0, matchedBy: null, parentHref: null, parentId: null, parentTag: null },
    timings: { gotoMs: 0, safeBrowsingMs: 0, androidProbeMs: 0, androidClickMs: 0, iosProbeMs: 0, iosClickMs: 0, totalMs: PER_URL_TIMEOUT_MS },
  };
}

async function runPlatformClicksOnFreshPage(context, originalUrl, candidates, type) {
  const freshPage = await context.newPage();
  try {
    await freshPage.goto(originalUrl, { waitUntil: 'domcontentloaded', timeout: PAGE_TIMEOUT });
    await shortSettle(freshPage);
    const maxAttempts = Math.min(candidates.length, CLICK_CANDIDATE_LIMIT);
    let best = null;
    let totalClickMs = 0;
    for (let i = 0; i < maxAttempts; i++) {
      const cand = candidates[i];
      const t = nowMs();
      const clickRes = await clickTrace(freshPage, cand, type);
      totalClickMs += nowMs() - t;
      best = { candidate: cand, click: clickRes, chosenCandidateIndex: i, candidateAttempts: i + 1, totalClickMs };
      if (clickRes?.ok) break;
      if (i < maxAttempts - 1) {
        await freshPage.goto(originalUrl, { waitUntil: 'domcontentloaded', timeout: PAGE_TIMEOUT }).catch(() => {});
        await shortSettle(freshPage);
      }
    }
    return best;
  } finally {
    await freshPage.close().catch(() => {});
  }
}

function iosPwaHighPriorityHit(candidate, probeResult, clickResult) {
  const blob = [
    candidate?.href || '',
    candidate?.parentHref || '',
    candidate?.absHref || '',
    candidate?.absParentHref || '',
    probeResult?.finalUrl || '',
    clickResult?.requestUrl || '',
    clickResult?.navUrl || '',
    clickResult?.popupUrl || '',
    clickResult?.finalPageUrl || '',
  ].join(' ').toLowerCase();
  return /\/pwa(\b|\/|\?|#)/i.test(blob);
}

async function auditOne(browser, url, ctxInfo) {
  const startedAt = nowMs();
  const workDir = path.join(ctxInfo.baseDir, sanitizeFilename(new URL(url).hostname + '_' + startedAt));
  await ensureDir(workDir);

  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    acceptDownloads: false,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    viewport: { width: 1440, height: 900 },
  });
  const page = await context.newPage();

  const result = {
    url,
    status: 'UNKNOWN',
    httpStatus: null,
    pageState: 'UNKNOWN',
    downloadState: 'UNKNOWN',
    siteOk: false,
    blockedByBrowser: false,
    blockedBySafeBrowsingApi: false,
    blockedReason: null,
    finalUrl: null,
    android: { state: 'NO_LINK', mode: 'UNKNOWN', reason: 'not_checked', href: null, probe: null, click: null, chosenCandidateIndex: -1, candidateAttempts: 0 },
    ios: { state: 'NO_LINK', mode: 'UNKNOWN', reason: 'not_checked', href: null, probe: null, click: null, pwaEvidence: null, chosenCandidateIndex: -1, candidateAttempts: 0, matchedBy: null, parentHref: null, parentId: null, parentTag: null },
    timings: { gotoMs: 0, safeBrowsingMs: 0, androidProbeMs: 0, androidClickMs: 0, iosProbeMs: 0, iosClickMs: 0, totalMs: 0 },
  };

  let timer = null;
  let timedOut = false;

  try {
    timer = setTimeout(async () => {
      timedOut = true;
      try { await page.close(); } catch {}
      try { await context.close(); } catch {}
    }, PER_URL_TIMEOUT_MS);

    logStep('start', ctxInfo.index, ctxInfo.total, url);

    let t = nowMs();
    const gotoRes = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: PAGE_TIMEOUT });
    await shortSettle(page);
    result.finalUrl = page.url();
    result.httpStatus = normStatus(gotoRes?.status?.());
    result.timings.gotoMs = nowMs() - t;
    logStep('goto', ctxInfo.index, ctxInfo.total, `done ${result.timings.gotoMs}ms`);

    const html = await page.content().catch(() => '');
    const text = await page.textContent('body').catch(() => '');
    const title = await page.title().catch(() => '');
    if (looksBlockedByBrowserPage(result.finalUrl, html, text, title) || String(result.finalUrl).startsWith('chrome-error://')) {
      result.blockedByBrowser = true;
      result.blockedReason = 'browser_warning_or_error_page';
    }

    t = nowMs();
    const sb = await safeBrowsingCheck(url);
    result.safeBrowsing = sb;
    if (sb.enabled && sb.matched) {
      result.blockedBySafeBrowsingApi = true;
      result.blockedReason = result.blockedReason || 'safebrowsing_match';
    }
    result.timings.safeBrowsingMs = nowMs() - t;
    logStep('safebrowsing', ctxInfo.index, ctxInfo.total, sb.enabled ? `done ${result.timings.safeBrowsingMs}ms` : 'skipped');

    result.siteOk = !!result.httpStatus && result.httpStatus < 400 && !result.blockedByBrowser && !result.blockedBySafeBrowsingApi;
    result.pageState = result.siteOk ? 'OK' : (result.blockedByBrowser || result.blockedBySafeBrowsingApi ? 'BLOCKED' : 'SITE_FAIL');

    const basePwaEvidence = await detectPwaEvidence(page);
    const [androidCands, iosCands] = await Promise.all([
      collectCandidates(page, 'android'),
      collectCandidates(page, 'ios'),
    ]);

    if (androidCands.length) {
      let best = null;
      const candidates = androidCands.slice(0, PROBE_CANDIDATE_LIMIT);
      const probeResults = [];
      for (let i = 0; i < candidates.length; i++) {
        const cand = candidates[i];
        t = nowMs();
        const probeRes = await probe(context, cand.absHref || cand.absParentHref || cand.rawHref, 'android');
        result.timings.androidProbeMs += nowMs() - t;
        probeResults.push({ cand, probeRes, idx: i });
        if (probeRes?.ok) {
          best = {
            state: 'OK',
            mode: probeRes?.mode || 'UNKNOWN',
            reason: probeRes?.reason || 'ok',
            href: cand.absHref || cand.absParentHref || cand.rawHref || null,
            probe: probeRes,
            click: null,
            chosenCandidateIndex: i,
            candidateAttempts: i + 1,
          };
          break;
        }
      }
      if (!best) {
        const clickRun = await runPlatformClicksOnFreshPage(context, url, candidates, 'android');
        result.timings.androidClickMs += clickRun?.totalClickMs || 0;
        const probeMatch = probeResults[clickRun?.chosenCandidateIndex ?? 0] || probeResults[probeResults.length - 1];
        const cand = clickRun?.candidate || probeMatch?.cand;
        const clickRes = clickRun?.click || null;
        const probeRes = probeMatch?.probeRes || null;
        const ok = !!(probeRes?.ok || clickRes?.ok);
        best = {
          state: ok ? 'OK' : 'HAS_BTN_BUT_FAIL',
          mode: clickRes?.mode !== 'UNKNOWN' ? clickRes?.mode : (probeRes?.mode || 'UNKNOWN'),
          reason: clickRes?.reason || probeRes?.reason || (ok ? 'ok' : 'btn_but_no_valid_download'),
          href: cand?.absHref || cand?.absParentHref || cand?.rawHref || null,
          probe: probeRes,
          click: clickRes,
          chosenCandidateIndex: clickRun?.chosenCandidateIndex ?? (probeResults.length - 1),
          candidateAttempts: clickRun?.candidateAttempts ?? probeResults.length,
        };
      }
      Object.assign(result.android, best || {});
      logStep('android-probe', ctxInfo.index, ctxInfo.total, `done ${result.timings.androidProbeMs}ms`);
      logStep('android-click', ctxInfo.index, ctxInfo.total, `done ${result.timings.androidClickMs}ms`);
    } else {
      logStep('android-probe', ctxInfo.index, ctxInfo.total, 'skipped');
      logStep('android-click', ctxInfo.index, ctxInfo.total, 'skipped');
    }

    if (iosCands.length) {
      let best = null;
      const candidates = iosCands.slice(0, PROBE_CANDIDATE_LIMIT);
      const probeResults = [];
      for (let i = 0; i < candidates.length; i++) {
        const cand = candidates[i];
        t = nowMs();
        const probeRes = await probe(context, cand.absHref || cand.absParentHref || cand.rawHref, 'ios');
        result.timings.iosProbeMs += nowMs() - t;
        probeResults.push({ cand, probeRes, idx: i });
        const pwaHit = iosPwaHighPriorityHit(cand, probeRes, null);
        if (probeRes?.ok || (pwaHit && (basePwaEvidence?.score || 0) >= 2)) {
          best = {
            state: 'OK',
            mode: probeRes?.ok ? (probeRes?.mode || 'UNKNOWN') : 'PWA',
            reason: probeRes?.ok ? (probeRes?.reason || 'ok') : 'pwa_url_and_evidence',
            href: cand.absHref || cand.absParentHref || cand.rawHref || null,
            probe: probeRes,
            click: null,
            pwaEvidence: basePwaEvidence,
            chosenCandidateIndex: i,
            candidateAttempts: i + 1,
            matchedBy: cand.matchedBy,
            parentHref: cand.absParentHref || cand.parentHref || null,
            parentId: cand.parentId || null,
            parentTag: cand.parentTag || null,
          };
          break;
        }
      }
      if (!best) {
        const clickRun = await runPlatformClicksOnFreshPage(context, url, candidates, 'ios');
        result.timings.iosClickMs += clickRun?.totalClickMs || 0;
        const probeMatch = probeResults[clickRun?.chosenCandidateIndex ?? 0] || probeResults[probeResults.length - 1];
        const cand = clickRun?.candidate || probeMatch?.cand;
        const clickRes = clickRun?.click || null;
        const probeRes = probeMatch?.probeRes || null;
        const pwaEvidence = clickRes?.pwaEvidence || basePwaEvidence;
        const pwaHit = iosPwaHighPriorityHit(cand, probeRes, clickRes);
        let state = 'HAS_BTN_BUT_FAIL';
        let mode = clickRes?.mode !== 'UNKNOWN' ? clickRes?.mode : (probeRes?.mode || 'UNKNOWN');
        let reason = clickRes?.reason || probeRes?.reason || 'btn_but_no_valid_ios_chain';
        if (probeRes?.ok || clickRes?.ok) {
          state = 'OK';
          if (pwaHit && mode === 'UNKNOWN') mode = 'PWA';
        } else if (pwaHit) {
          mode = (pwaEvidence?.score || 0) >= 2 ? 'PWA' : 'PWA_CANDIDATE';
          state = (pwaEvidence?.score || 0) >= 2 ? 'OK' : 'HAS_BTN_BUT_FAIL';
          reason = (pwaEvidence?.score || 0) >= 2 ? 'pwa_url_and_evidence' : 'pwa_url_without_enough_evidence';
        } else if ((pwaEvidence?.score || 0) >= 2) {
          state = 'OK';
          mode = 'PWA';
          reason = 'pwa_evidence_on_page';
        }
        best = {
          state,
          mode,
          reason,
          href: cand?.absHref || cand?.absParentHref || cand?.rawHref || null,
          probe: probeRes,
          click: clickRes,
          pwaEvidence,
          chosenCandidateIndex: clickRun?.chosenCandidateIndex ?? (probeResults.length - 1),
          candidateAttempts: clickRun?.candidateAttempts ?? probeResults.length,
          matchedBy: cand?.matchedBy,
          parentHref: cand?.absParentHref || cand?.parentHref || null,
          parentId: cand?.parentId || null,
          parentTag: cand?.parentTag || null,
        };
      }
      Object.assign(result.ios, best || {});
      logStep('ios-probe', ctxInfo.index, ctxInfo.total, `done ${result.timings.iosProbeMs}ms`);
      logStep('ios-click', ctxInfo.index, ctxInfo.total, `done ${result.timings.iosClickMs}ms`);
    } else {
      result.ios.pwaEvidence = basePwaEvidence;
      logStep('ios-probe', ctxInfo.index, ctxInfo.total, 'skipped');
      logStep('ios-click', ctxInfo.index, ctxInfo.total, 'skipped');
    }

    result.downloadState =
      result.android.state === 'OK' || result.ios.state === 'OK'
        ? 'OK'
        : (result.android.state === 'HAS_BTN_BUT_FAIL' || result.ios.state === 'HAS_BTN_BUT_FAIL')
          ? 'BTN_FAIL'
          : 'NO_LINK';

    if (result.blockedByBrowser || result.blockedBySafeBrowsingApi) result.status = 'BLOCKED';
    else if (result.siteOk) result.status = 'OK';
    else result.status = 'SITE_FAIL';

    result.timings.totalMs = nowMs() - startedAt;
    logStep('finish', ctxInfo.index, ctxInfo.total, `done ${result.timings.totalMs}ms`);
    return result;
  } catch (e) {
    if (timedOut) {
      const timeoutResult = createTimeoutResult(url);
      timeoutResult.timings.totalMs = nowMs() - startedAt;
      logStep('finish', ctxInfo.index, ctxInfo.total, `done ${timeoutResult.timings.totalMs}ms timeout`);
      return timeoutResult;
    }
    result.status = 'SITE_FAIL';
    result.pageState = 'SITE_FAIL';
    result.downloadState = 'UNKNOWN';
    result.siteOk = false;
    result.error = e?.message || 'unknown';
    result.timings.totalMs = nowMs() - startedAt;
    logStep('finish', ctxInfo.index, ctxInfo.total, `done ${result.timings.totalMs}ms error`);
    return result;
  } finally {
    if (timer) clearTimeout(timer);
    try { await page.close(); } catch {}
    try { await context.close(); } catch {}
  }
}

async function mapLimit(items, limit, worker) {
  const out = new Array(items.length);
  let idx = 0;
  async function run() {
    while (true) {
      const cur = idx++;
      if (cur >= items.length) break;
      out[cur] = await worker(items[cur], cur);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return out;
}

function slowStep(t) {
  const pairs = [
    ['goto', t.gotoMs || 0],
    ['safebrowsing', t.safeBrowsingMs || 0],
    ['androidProbe', t.androidProbeMs || 0],
    ['androidClick', t.androidClickMs || 0],
    ['iosProbe', t.iosProbeMs || 0],
    ['iosClick', t.iosClickMs || 0],
  ].sort((a, b) => b[1] - a[1]);
  return pairs[0]?.[0] || 'unknown';
}

function summarize(results) {
  const summary = {
    total: results.length,
    site_ok: 0,
    site_fail: 0,
    site_timeout: 0,
    blocked: 0,
    android_ok: 0,
    android_btn_fail: 0,
    android_no_link: 0,
    ios_ok: 0,
    ios_btn_fail: 0,
    ios_no_link: 0,
    ios_pwa_ok: 0,
    ios_store_ok: 0,
    ios_unknown: 0,
  };
  for (const r of results) {
    if (r.status === 'TIMEOUT') summary.site_timeout++;
    else if (r.siteOk) summary.site_ok++;
    else summary.site_fail++;
    if (r.blockedByBrowser || r.blockedBySafeBrowsingApi) summary.blocked++;
    if (r.android.state === 'OK') summary.android_ok++;
    else if (r.android.state === 'HAS_BTN_BUT_FAIL') summary.android_btn_fail++;
    else summary.android_no_link++;
    if (r.ios.state === 'OK') {
      summary.ios_ok++;
      if (r.ios.mode === 'PWA') summary.ios_pwa_ok++;
      else if (r.ios.mode === 'STORE' || r.ios.mode === 'DIRECT_DOWNLOAD') summary.ios_store_ok++;
      else summary.ios_unknown++;
    } else if (r.ios.state === 'HAS_BTN_BUT_FAIL') {
      summary.ios_btn_fail++;
    } else {
      summary.ios_no_link++;
    }
  }
  return summary;
}

function perfSummary(results) {
  const n = results.length || 1;
  const avg = (k) => Math.round(results.reduce((s, r) => s + (r.timings?.[k] || 0), 0) / n);
  const sorted = [...results].sort((a, b) => (b.timings?.totalMs || 0) - (a.timings?.totalMs || 0));
  return {
    avgTotalMs: avg('totalMs'),
    maxTotalMs: Math.max(...results.map((r) => r.timings?.totalMs || 0), 0),
    avgGotoMs: avg('gotoMs'),
    avgAndroidProbeMs: avg('androidProbeMs'),
    avgAndroidClickMs: avg('androidClickMs'),
    avgIosProbeMs: avg('iosProbeMs'),
    avgIosClickMs: avg('iosClickMs'),
    slowestUrls: sorted.slice(0, 10).map((r) => ({ url: r.url, totalMs: r.timings?.totalMs || 0, slowStep: slowStep(r.timings || {}) })),
  };
}

function cnState(state) {
  const map = { OK: '正常', HAS_BTN_BUT_FAIL: '有按钮但失败', NO_LINK: '未发现链接' };
  return map[state] || state || '-';
}

async function writeExcelReport(payload, xlsxFile) {
  const wb = new ExcelJS.Workbook();
  const ws = wb.addWorksheet('全量结果');
  const siteFailWs = wb.addWorksheet('页面异常');
  const chainFailWs = wb.addWorksheet('链路异常');

  const columns = [
    { header: '域名', key: 'url', width: 36 },
    { header: '页面状态', key: 'status', width: 14 },
    { header: 'HTTP状态', key: 'httpStatus', width: 10 },
    { header: '页面可访问', key: 'siteOk', width: 10 },
    { header: '浏览器拦截', key: 'blockedByBrowser', width: 10 },
    { header: '安全接口拦截', key: 'blockedBySafeBrowsingApi', width: 12 },
    { header: '拦截原因', key: 'blockedReason', width: 20 },
    { header: 'Android状态', key: 'androidState', width: 14 },
    { header: 'Android模式', key: 'androidMode', width: 12 },
    { header: 'Android原因', key: 'androidReason', width: 28 },
    { header: 'Android候选索引', key: 'androidChosenCandidateIndex', width: 12 },
    { header: 'Android尝试次数', key: 'androidCandidateAttempts', width: 12 },
    { header: 'iOS状态', key: 'iosState', width: 14 },
    { header: 'iOS模式', key: 'iosMode', width: 12 },
    { header: 'iOS原因', key: 'iosReason', width: 28 },
    { header: 'iOS候选索引', key: 'iosChosenCandidateIndex', width: 12 },
    { header: 'iOS尝试次数', key: 'iosCandidateAttempts', width: 12 },
    { header: 'iOS命中方式', key: 'iosMatchedBy', width: 16 },
    { header: 'iOS父级链接', key: 'iosParentHref', width: 32 },
    { header: 'iOS父级ID', key: 'iosParentId', width: 16 },
    { header: 'iOS父级Tag', key: 'iosParentTag', width: 12 },
    { header: 'PWA证据分', key: 'pwaScore', width: 10 },
    { header: '最终地址', key: 'finalUrl', width: 40 },
    { header: '总耗时(ms)', key: 'totalMs', width: 12 },
    { header: '最慢步骤', key: 'slowStep', width: 14 },
  ];
  ws.columns = columns;
  siteFailWs.columns = columns;
  chainFailWs.columns = columns;

  const rows = (payload.results || []).map((r) => ({
    url: r.url,
    status: r.status,
    httpStatus: r.httpStatus ?? '',
    siteOk: r.siteOk ? '是' : '否',
    blockedByBrowser: r.blockedByBrowser ? '是' : '否',
    blockedBySafeBrowsingApi: r.blockedBySafeBrowsingApi ? '是' : '否',
    blockedReason: r.blockedReason || r.error || '',
    androidState: cnState(r.android?.state),
    androidMode: r.android?.mode || '',
    androidReason: r.android?.reason || '',
    androidChosenCandidateIndex: r.android?.chosenCandidateIndex ?? '',
    androidCandidateAttempts: r.android?.candidateAttempts ?? '',
    iosState: cnState(r.ios?.state),
    iosMode: r.ios?.mode || '',
    iosReason: r.ios?.reason || '',
    iosChosenCandidateIndex: r.ios?.chosenCandidateIndex ?? '',
    iosCandidateAttempts: r.ios?.candidateAttempts ?? '',
    iosMatchedBy: r.ios?.matchedBy || '',
    iosParentHref: r.ios?.parentHref || '',
    iosParentId: r.ios?.parentId || '',
    iosParentTag: r.ios?.parentTag || '',
    pwaScore: r.ios?.pwaEvidence?.score ?? '',
    finalUrl: r.finalUrl || '',
    totalMs: r.timings?.totalMs || 0,
    slowStep: slowStep(r.timings || {}),
  }));

  rows.forEach((row) => ws.addRow(row));
  const results = payload.results || [];
  const siteFailUrls = new Set(results.filter((r) => !r.siteOk || r.blockedByBrowser || r.blockedBySafeBrowsingApi || r.status === 'TIMEOUT').map((r) => r.url));
  const chainFailUrls = new Set(results.filter((r) => r.siteOk && (r.android?.state !== 'OK' || r.ios?.state !== 'OK')).map((r) => r.url));
  rows.filter((row) => siteFailUrls.has(row.url)).forEach((row) => siteFailWs.addRow(row));
  rows.filter((row) => chainFailUrls.has(row.url)).forEach((row) => chainFailWs.addRow(row));

  [ws, siteFailWs, chainFailWs].forEach((sheet) => {
    sheet.getRow(1).font = { bold: true };
    sheet.views = [{ state: 'frozen', ySplit: 1 }];
    sheet.autoFilter = { from: 'A1', to: 'Y1' };
  });

  await ensureDir(path.dirname(xlsxFile));
  await wb.xlsx.writeFile(xlsxFile);
}

function buildMarkdownReport(payload) {
  const s = payload.summary || {};
  const p = payload.perfSummary || {};
  const lines = [
    '# 任务B下载页审计报告',
    '',
    `- 生成时间：${payload.generatedAt || '-'}`,
    `- 总数：${s.total || 0}`,
    `- 站点：正常 ${s.site_ok || 0} / 失败 ${s.site_fail || 0} / 超时 ${s.site_timeout || 0} / 拦截 ${s.blocked || 0}`,
    `- Android：正常 ${s.android_ok || 0} / 按钮失败 ${s.android_btn_fail || 0} / 无链接 ${s.android_no_link || 0}`,
    `- iOS：正常 ${s.ios_ok || 0} / STORE ${s.ios_store_ok || 0} / PWA ${s.ios_pwa_ok || 0} / 按钮失败 ${s.ios_btn_fail || 0} / 无链接 ${s.ios_no_link || 0}`,
    `- 平均总耗时：${p.avgTotalMs || 0}ms / 最大总耗时：${p.maxTotalMs || 0}ms`,
    '',
    '## 异常明细',
    ''
  ];
  const failures = payload.failures || [];
  if (!failures.length) {
    lines.push('本次未发现异常。');
    return lines.join('\n');
  }
  failures.forEach((r, i) => {
    lines.push(`### ${i + 1}. ${r.url}`);
    lines.push(`- 页面状态：${r.status || '-'} / HTTP=${r.httpStatus ?? '-'} / 可访问=${r.siteOk ? '是' : '否'}`);
    lines.push(`- 浏览器拦截：${r.blockedByBrowser ? '是' : '否'} / 安全接口拦截：${r.blockedBySafeBrowsingApi ? '是' : '否'}`);
    lines.push(`- 拦截原因：${r.blockedReason || r.error || '-'}`);
    lines.push(`- 最终地址：${r.finalUrl || '-'}`);
    lines.push(`- Android：${cnState(r.android?.state)} / 模式=${r.android?.mode || '-'} / 原因=${r.android?.reason || '-'} / 候选=${r.android?.chosenCandidateIndex ?? '-'} / 尝试=${r.android?.candidateAttempts ?? '-'}`);
    lines.push(`- iOS：${cnState(r.ios?.state)} / 模式=${r.ios?.mode || '-'} / 原因=${r.ios?.reason || '-'} / 命中=${r.ios?.matchedBy || '-'} / 父级=${r.ios?.parentTag || '-'}#${r.ios?.parentId || ''}`);
    lines.push(`- 耗时：${r.timings?.totalMs || 0}ms / 最慢步骤=${slowStep(r.timings || {})}`);
    lines.push('');
  });
  return lines.join('\n');
}

async function main() {
  const outFile = arg('--out-file', 'result.json');
  const urls = await readUrls();

  await ensureDir(path.dirname(outFile));
  const baseDir = path.join(process.cwd(), `app_audit_artifacts_${Date.now()}`);
  await ensureDir(baseDir);

  logBatch(`start total=${urls.length}`);

  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  try {
    const results = await mapLimit(urls, MAX_WORKERS, (url, i) => auditOne(browser, url, { baseDir, index: i + 1, total: urls.length }));

    logBatch('urls finished');

    const payload = {
      generatedAt: new Date().toISOString(),
      summary: summarize(results),
      perfSummary: perfSummary(results),
      results,
      failures: results.filter((r) => !r.siteOk || r.blockedByBrowser || r.blockedBySafeBrowsingApi || r.android.state !== 'OK' || r.ios.state !== 'OK'),
    };

    logBatch('writing json');
    await fs.writeFile(outFile, JSON.stringify(payload, null, 2), 'utf8');

    const mdFile = outFile.replace(/\.json$/i, '.md');
    const xlsxFile = outFile.replace(/\.json$/i, '.xlsx');

    if (!DISABLE_XLSX) {
      logBatch('writing xlsx');
      await writeExcelReport(payload, xlsxFile);
    } else {
      logBatch('writing xlsx skipped');
    }

    if (!DISABLE_MARKDOWN) {
      logBatch('writing markdown');
      await fs.writeFile(mdFile, buildMarkdownReport(payload), 'utf8');
    } else {
      logBatch('writing markdown skipped');
    }

    logBatch('done');
    console.log(`done: ${urls.length} urls`);
    console.log(`result: ${outFile}`);
    if (!DISABLE_XLSX) console.log(`xlsx: ${xlsxFile}`);
    if (!DISABLE_MARKDOWN) console.log(`report: ${mdFile}`);
    console.log(`artifacts: ${baseDir}`);
  } finally {
    await browser.close().catch(() => {});
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
