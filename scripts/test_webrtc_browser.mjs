#!/usr/bin/env node
// Headless Chrome and Firefox check for the WebRTC leak test page.
// Requires Playwright: npm install --prefix /tmp/webrtc-test playwright
// Firefox browser: PLAYWRIGHT_BROWSERS_PATH=0 is not required; install with
//   npx --prefix /tmp/webrtc-test playwright install firefox
import { createRequire } from 'module';
import { spawn } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const playwrightPath = process.env.PLAYWRIGHT_PATH || '/tmp/webrtc-test/node_modules/playwright/index.js';
const { chromium, firefox } = require(playwrightPath);

const PORT = process.env.PORT || '8765';
const ORIGIN = 'http://127.0.0.1:' + PORT;
const ALLOWED = new Set(['127.0.0.1', 'localhost', 'fonts.googleapis.com', 'fonts.gstatic.com', 'api.ipify.org']);

function mockScript(mode) {
    return `(() => {
        window.fetch = function (url) {
            if (String(url).indexOf('ipify') === -1) return Promise.reject(new Error('unexpected ' + url));
            return Promise.resolve({ ok: true, json: function () { return Promise.resolve({ ip: '203.0.113.10' }); } });
        };
        ${mode === 'blocked' ? 'window.RTCPeerConnection = function () { throw new Error("disabled"); };' : ''}
        ${mode === 'blocked' ? '' : `
        function Fake() {
            this.iceGatheringState = 'new';
            this.localDescription = { sdp: '' };
            this.onicecandidate = null;
            this.onicegatheringstatechange = null;
        }
        Fake.prototype.createDataChannel = function () {};
        Fake.prototype.createOffer = function () { return Promise.resolve({ type: 'offer', sdp: '' }); };
        Fake.prototype.setLocalDescription = function () {
            var self = this;
            var rows = ${mode === 'leak'
                ? `[{ candidate: 'candidate:1 1 udp 1686052607 198.51.100.20 50000 typ srflx raddr 0.0.0.0 rport 0', address: '198.51.100.20', type: 'srflx', protocol: 'udp' },
                    { candidate: 'candidate:2 1 udp 2122262783 abcdef.local 50001 typ host', address: 'abcdef.local', type: 'host', protocol: 'udp' }]`
                : `[{ candidate: 'candidate:1 1 udp 1686052607 203.0.113.10 50000 typ srflx raddr 0.0.0.0 rport 0', address: '203.0.113.10', type: 'srflx', protocol: 'udp' },
                    { candidate: 'candidate:2 1 udp 2122262783 abcdef.local 50001 typ host', address: 'abcdef.local', type: 'host', protocol: 'udp' }]`};
            setTimeout(function () {
                rows.forEach(function (row) { if (self.onicecandidate) self.onicecandidate({ candidate: row }); });
                self.iceGatheringState = 'complete';
                if (self.onicecandidate) self.onicecandidate({ candidate: null });
                if (self.onicegatheringstatechange) self.onicegatheringstatechange();
            }, 30);
            return Promise.resolve();
        };
        Fake.prototype.close = function () {};
        window.RTCPeerConnection = Fake;
        `}
    })();`;
}

async function expectVerdict(page, mode) {
    const verdict = page.locator('#leak-result .leak-verdict');
    await verdict.waitFor({ timeout: 15000 });
    const text = (await verdict.innerText()).trim();
    const result = await page.locator('#leak-result').innerText();
    if (mode === 'leak') {
        if (text !== 'Possible leak: WebRTC shows a different public IP') throw new Error(mode + ' text: ' + text);
        const href = await page.locator('#leak-result a[href*="198.51.100.20"]').getAttribute('href');
        if (href !== '/?tab=ip&ip=198.51.100.20&full=1') throw new Error('lookup href ' + href);
        if (result.indexOf('not a leak') === -1) throw new Error('mDNS note missing');
    } else if (mode === 'ok') {
        if (text !== 'No leak') throw new Error(mode + ' text: ' + text);
        if (result.indexOf('not a leak') === -1) throw new Error('mDNS note missing on no-leak');
        if (result.indexOf('198.51.100.20') !== -1) throw new Error('unexpected leaked address');
    } else if (mode === 'blocked') {
        if (text !== 'WebRTC blocked/disabled') throw new Error(mode + ' text: ' + text);
    }
    return text;
}

async function runMock(browser, mode) {
    const page = await browser.newPage();
    await page.addInitScript({ content: mockScript(mode) });
    await page.goto(ORIGIN + '/tools/webrtc-leak-test/', { waitUntil: 'domcontentloaded' });
    const text = await expectVerdict(page, mode);
    if (mode === 'ok') {
        await page.locator('#leak-again').click();
        await page.locator('.leak-pending').waitFor({ timeout: 5000 });
        await expectVerdict(page, 'ok');
    }
    await page.close();
    return text;
}

async function runReal(browser, name, shots) {
    const page = await browser.newPage();
    const hosts = new Set();
    const errors = [];
    page.on('request', function (request) {
        try { hosts.add(new URL(request.url()).hostname); } catch (err) {}
    });
    page.on('pageerror', function (err) { errors.push(String(err)); });
    await page.goto(ORIGIN + '/tools/webrtc-leak-test/', { waitUntil: 'domcontentloaded' });
    const verdict = page.locator('#leak-result .leak-verdict');
    await verdict.waitFor({ timeout: 20000 });
    const text = (await verdict.innerText()).trim();
    const known = ['No leak', 'Possible leak: WebRTC shows a different public IP', 'WebRTC blocked/disabled'];
    const result = await page.locator('#leak-result').innerText();
    if (known.indexOf(text) === -1 && result.indexOf('could not read the address') === -1) {
        throw new Error(name + ' unexpected result: ' + text);
    }
    const unexpected = [...hosts].filter(function (host) { return !ALLOWED.has(host); });
    if (unexpected.length) throw new Error(name + ' unexpected hosts: ' + unexpected.join(', '));
    if (errors.length) throw new Error(name + ' page errors: ' + errors.join(' | '));
    const overflow = await page.evaluate(function () { return document.documentElement.scrollWidth > document.documentElement.clientWidth + 1; });
    if (name === 'chrome' && shots) {
        async function frame() {
            const visible = await page.evaluate(function () {
                var el = document.querySelector('.leak-verdict');
                var rect = el.getBoundingClientRect();
                return rect.top >= 76 && rect.bottom <= window.innerHeight - 8;
            });
            if (!visible) {
                await page.evaluate(function () {
                    var el = document.querySelector('#webrtc-leak');
                    var top = el.getBoundingClientRect().top + window.scrollY - 80;
                    window.scrollTo(0, Math.max(0, top));
                });
            }
        }
        await page.setViewportSize({ width: 1280, height: 900 });
        await frame();
        await page.screenshot({ path: shots.desktop, fullPage: false });
        await page.setViewportSize({ width: 390, height: 844 });
        await frame();
        const mobileOverflow = await page.evaluate(function () { return document.documentElement.scrollWidth > document.documentElement.clientWidth + 1; });
        await page.screenshot({ path: shots.mobile, fullPage: false });
        if (mobileOverflow) throw new Error('mobile page overflows horizontally');
    }
    if (overflow && name === 'chrome') throw new Error('desktop page overflows horizontally');
    await page.close();
    return { text: text, hosts: [...hosts].sort() };
}

const server = spawn('python3', ['-m', 'http.server', PORT, '--bind', '127.0.0.1'], { cwd: root, stdio: 'ignore' });
function stop() { if (!server.killed) server.kill(); }

try {
    await new Promise(function (resolve) { setTimeout(resolve, 300); });
    const chrome = await chromium.launch({ channel: 'chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const fox = await firefox.launch({ headless: true });
    try {
        for (const mode of ['leak', 'ok', 'blocked']) {
            const chromeText = await runMock(chrome, mode);
            const foxText = await runMock(fox, mode);
            console.log('mock', mode, 'chrome', chromeText, 'firefox', foxText);
        }
        const shots = {
            desktop: '/opt/cursor/artifacts/webrtc_leak_desktop.png',
            mobile: '/opt/cursor/artifacts/webrtc_leak_mobile.png'
        };
        const chromeReal = await runReal(chrome, 'chrome', shots);
        const foxReal = await runReal(fox, 'firefox', null);
        console.log('real chrome', chromeReal.text, 'hosts', chromeReal.hosts.join(' '));
        console.log('real firefox', foxReal.text, 'hosts', foxReal.hosts.join(' '));
    } finally {
        await chrome.close();
        await fox.close();
    }
} catch (err) {
    console.error(err);
    stop();
    process.exit(1);
}
stop();
console.log('browser tests ok');
