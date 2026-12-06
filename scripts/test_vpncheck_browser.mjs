#!/usr/bin/env node
// Headless Chrome and Firefox checks for the VPN check page.
// The tools API is mocked. Requires Playwright:
//   npm install --prefix /tmp/vpn-check-test playwright
//   npx --prefix /tmp/vpn-check-test playwright install firefox
import { createRequire } from 'module';
import { spawn } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const playwrightPath = process.env.PLAYWRIGHT_PATH || '/tmp/vpn-check-test/node_modules/playwright/index.js';
const { chromium, firefox } = require(playwrightPath);

const PORT = process.env.PORT || '8766';
const ORIGIN = 'http://127.0.0.1:' + PORT;
const ALLOWED = new Set(['127.0.0.1', 'localhost', 'fonts.googleapis.com', 'fonts.gstatic.com']);

function payload(mode) {
    if (mode === 'tor') {
        return {
            ip: '203.0.113.80',
            version: 4,
            asn: 'AS60729',
            org: 'Example Tor network',
            country: 'Germany',
            is_tor: true,
            is_hosting: true,
            is_known_vpn: false,
            vpn_provider: null,
            verdict: 'tor',
            sources: ['example']
        };
    }
    return {
        ip: '203.0.113.10',
        version: 4,
        asn: 'AS9009',
        org: 'Mullvad VPN AB',
        country: 'Sweden',
        is_tor: false,
        is_hosting: true,
        is_known_vpn: true,
        vpn_provider: 'Mullvad',
        verdict: 'vpn',
        sources: ['example']
    };
}

function resolvers(mode) {
    if (mode === 'leak') {
        return [{
            ip: '198.51.100.53',
            asn: 'AS7922',
            org: 'Comcast Cable Communications, LLC',
            country: 'United States',
            ptr: 'dns.example'
        }];
    }
    if (mode === 'tor') {
        return [{
            ip: '9.9.9.9',
            asn: 'AS19281',
            org: 'Quad9',
            country: 'Switzerland',
            ptr: 'dns9.quad9.net'
        }];
    }
    return [{
        ip: '203.0.113.53',
        asn: 'AS9009',
        org: 'Mullvad VPN AB',
        country: 'Sweden',
        ptr: 'dns.example'
    }];
}

function mockScript(mode) {
    const ip = mode === 'tor' ? '203.0.113.80' : '203.0.113.10';
    const srflx = mode === 'leak-webrtc'
        ? '198.51.100.20'
        : ip;
    return `(() => {
        window.__vpnSeen = [];
        const mode = ${JSON.stringify(mode)};
        const ipBody = ${JSON.stringify(payload(mode === 'down' ? 'private' : mode))};
        const dnsBody = ${JSON.stringify({ token: 'ignored', count: 1, resolvers: resolvers(mode === 'down' ? 'private' : mode) })};
        window.fetch = function (url) {
            const target = String(url);
            window.__vpnSeen.push(target);
            if (target.indexOf('ipify') !== -1) {
                return Promise.resolve({ ok: true, json: function () { return Promise.resolve({ ip: ${JSON.stringify(ip)} }); } });
            }
            if (target.indexOf('.dl.ignixip.com') !== -1) return Promise.reject(new Error('probe'));
            if (target.indexOf('/api/vpncheck') !== -1) {
                if (target !== 'https://tools.ignixip.com/api/vpncheck') return Promise.reject(new Error('bad vpn url ' + target));
                if (mode === 'down') return Promise.reject(new Error('down'));
                return Promise.resolve({ ok: true, json: function () { return Promise.resolve(ipBody); } });
            }
            if (target.indexOf('/api/dnsleak/') !== -1) {
                if (!/\\/api\\/dnsleak\\/[a-f0-9]{16}$/.test(target)) return Promise.reject(new Error('bad dns url ' + target));
                if (mode === 'down') return Promise.reject(new Error('down'));
                return Promise.resolve({ ok: true, json: function () { return Promise.resolve(dnsBody); } });
            }
            return Promise.reject(new Error('unexpected ' + target));
        };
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
            var rows = [
                { candidate: 'candidate:1 1 udp 1686052607 ${srflx} 50000 typ srflx raddr 0.0.0.0 rport 0', address: '${srflx}', type: 'srflx', protocol: 'udp' },
                { candidate: 'candidate:2 1 udp 2122262783 abcdef.local 50001 typ host', address: 'abcdef.local', type: 'host', protocol: 'udp' }
            ];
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
    })();`;
}

function expectedSummary(mode) {
    if (mode === 'leak') return 'issues';
    if (mode === 'down') return 'incomplete';
    return 'private';
}

async function expectMode(page, mode) {
    const summary = expectedSummary(mode);
    const box = page.locator('#vpn-summary[data-summary="' + summary + '"]');
    await box.waitFor({ timeout: 15000 });
    const title = (await page.locator('.vpn-summary-title').innerText()).trim();
    if (mode === 'private' || mode === 'tor') {
        if (title !== 'Looks private') throw new Error(mode + ' summary: ' + title);
    } else if (mode === 'leak') {
        if (title !== 'Some issues found') throw new Error(mode + ' summary: ' + title);
    } else if (title !== "Couldn't complete") {
        throw new Error(mode + ' summary: ' + title);
    }
    const ipText = await page.locator('#vpn-ip').innerText();
    const dnsText = await page.locator('#vpn-dns').innerText();
    const webrtcText = await page.locator('#leak-result .leak-verdict').innerText();
    if (webrtcText.trim() !== 'No leak') throw new Error(mode + ' webrtc: ' + webrtcText);
    if ((await page.locator('#leak-result').innerText()).indexOf('not a leak') === -1) {
        throw new Error(mode + ' missing mDNS note');
    }
    if (mode === 'down') {
        if (ipText.indexOf('This check is temporarily unavailable') === -1) throw new Error('ip card still available');
        if (dnsText.indexOf('This check is temporarily unavailable') === -1) throw new Error('dns card still available');
        if (await page.locator('#vpn-ip a[href*="tab=ip"]').count()) throw new Error('unavailable card invented a lookup');
    } else if (mode === 'tor') {
        if (ipText.indexOf('Sites will likely think this is Tor.') === -1) throw new Error('tor verdict missing: ' + ipText);
        if (ipText.indexOf('203.0.113.80') === -1) throw new Error('tor ip missing');
        if (dnsText.indexOf('No DNS leak.') === -1) throw new Error('tor dns: ' + dnsText);
        if (dnsText.indexOf('Quad9') === -1) throw new Error('quad9 missing');
        const href = await page.locator('#vpn-ip a[href*="203.0.113.80"]').getAttribute('href');
        if (href !== '/?tab=ip&ip=203.0.113.80&full=1') throw new Error('tor lookup ' + href);
    } else if (mode === 'leak') {
        if (dnsText.indexOf('DNS leak.') === -1) throw new Error('leak verdict missing: ' + dnsText);
        if (dnsText.indexOf('Comcast Cable Communications, LLC') === -1) throw new Error('isp missing');
        if (ipText.indexOf('Sites will likely think this is a VPN.') === -1) throw new Error('vpn verdict missing');
    } else {
        if (ipText.indexOf('Sites will likely think this is a VPN.') === -1) throw new Error('private ip: ' + ipText);
        if (ipText.indexOf('Mullvad VPN AB') === -1 || ipText.indexOf('Sweden') === -1) throw new Error('private details missing');
        if (dnsText.indexOf('No DNS leak.') === -1) throw new Error('private dns: ' + dnsText);
        const href = await page.locator('#vpn-ip a[href*="203.0.113.10"]').getAttribute('href');
        if (href !== '/?tab=ip&ip=203.0.113.10&full=1') throw new Error('lookup href ' + href);
        if ((await page.locator('#vpn-ip').innerHTML()).indexOf('/guides/why-is-my-vpn-ip-blacklisted/') === -1) {
            throw new Error('guide link missing on vpn result');
        }
    }
    const seen = await page.evaluate(function () { return window.__vpnSeen || []; });
    const probes = seen.filter(function (url) { return url.indexOf('.dl.ignixip.com') !== -1; });
    if (probes.length < 6) throw new Error(mode + ' probes ' + probes.length + ' ' + probes.join(' '));
    const tokenMatch = probes[0].match(/^https:\/\/([a-f0-9]{16})-(\d)\.dl\.ignixip\.com\/$/);
    if (!tokenMatch) throw new Error('probe url ' + probes[0]);
    for (let n = 1; n <= 6; n++) {
        const expected = 'https://' + tokenMatch[1] + '-' + n + '.dl.ignixip.com/';
        if (probes.indexOf(expected) === -1) throw new Error('missing ' + expected);
    }
    if (seen.filter(function (url) { return url === 'https://tools.ignixip.com/api/vpncheck'; }).length < 1) {
        throw new Error('vpncheck request missing');
    }
    return title;
}

async function shot(page, file) {
    await page.evaluate(async function () {
        if (document.fonts && document.fonts.ready) await document.fonts.ready;
        window.scrollTo(0, 0);
    });
    const overflow = await page.evaluate(function () {
        return document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    });
    await page.screenshot({ path: file, fullPage: true });
    if (overflow) throw new Error('page overflows horizontally: ' + file);
}

async function runMode(browser, mode, shots) {
    const page = await browser.newPage();
    const hosts = new Set();
    const errors = [];
    page.on('request', function (request) {
        try { hosts.add(new URL(request.url()).hostname); } catch (err) {}
    });
    page.on('pageerror', function (err) { errors.push(String(err)); });
    await page.addInitScript({ content: mockScript(mode) });
    await page.goto(ORIGIN + '/tools/vpn-check/', { waitUntil: 'domcontentloaded' });
    const title = await expectMode(page, mode);
    if (mode === 'private') {
        await page.locator('#vpn-again').click();
        await page.locator('#vpn-summary[data-summary="pending"]').waitFor({ timeout: 5000 });
        await expectMode(page, 'private');
    }
    const unexpected = [...hosts].filter(function (host) { return !ALLOWED.has(host); });
    if (unexpected.length) throw new Error(mode + ' unexpected hosts: ' + unexpected.join(', '));
    if (errors.length) throw new Error(mode + ' page errors: ' + errors.join(' | '));
    if (shots) {
        await page.setViewportSize({ width: 1280, height: 900 });
        await shot(page, shots.desktop);
        await page.setViewportSize({ width: 390, height: 844 });
        await shot(page, shots.mobile);
    }
    await page.close();
    return title;
}

const server = spawn('python3', ['-m', 'http.server', PORT, '--bind', '127.0.0.1'], { cwd: root, stdio: 'ignore' });
function stop() { if (!server.killed) server.kill(); }

try {
    await new Promise(function (resolve) { setTimeout(resolve, 300); });
    const chrome = await chromium.launch({ channel: 'chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const fox = await firefox.launch({ headless: true });
    try {
        const shots = {
            private: {
                desktop: '/opt/cursor/artifacts/vpn_check_private_desktop.png',
                mobile: '/opt/cursor/artifacts/vpn_check_private_mobile.png'
            },
            leak: {
                desktop: '/opt/cursor/artifacts/vpn_check_issues_desktop.png',
                mobile: '/opt/cursor/artifacts/vpn_check_issues_mobile.png'
            },
            down: {
                desktop: '/opt/cursor/artifacts/vpn_check_unavailable_desktop.png',
                mobile: '/opt/cursor/artifacts/vpn_check_unavailable_mobile.png'
            }
        };
        for (const mode of ['private', 'leak', 'tor', 'down']) {
            const chromeTitle = await runMode(chrome, mode, shots[mode] || null);
            const foxTitle = await runMode(fox, mode, null);
            console.log('mock', mode, 'chrome', chromeTitle, 'firefox', foxTitle);
        }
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
console.log('vpn browser tests ok');
