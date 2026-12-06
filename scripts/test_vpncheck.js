#!/usr/bin/env node
'use strict';
// Run after: python3 scripts/build_pages.py

var assert = require('assert');
var fs = require('fs');
var path = require('path');
var vpn = require('../vpn-check.js');
var share = require('../share.js');

function ipPayload(overrides) {
    var base = {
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
    Object.keys(overrides || {}).forEach(function (key) { base[key] = overrides[key]; });
    return base;
}

function resolver(overrides) {
    var base = {
        ip: '203.0.113.53',
        asn: 'AS9009',
        org: 'Mullvad VPN AB',
        country: 'Sweden',
        ptr: 'dns.example'
    };
    Object.keys(overrides || {}).forEach(function (key) { base[key] = overrides[key]; });
    return base;
}

assert.strictEqual(vpn.UNAVAILABLE, 'This check is temporarily unavailable');
assert.strictEqual(vpn.SUMMARY.private.text, 'Looks private');
assert.strictEqual(vpn.SUMMARY.issues.text, 'Some issues found');
assert.strictEqual(vpn.SUMMARY.incomplete.text, "Couldn't complete");
assert.strictEqual(vpn.vpnUrl(), 'https://tools.ignixip.com/api/vpncheck');
assert.strictEqual(vpn.vpnUrl('203.0.113.10'), 'https://tools.ignixip.com/api/vpncheck?ip=203.0.113.10');
assert.strictEqual(vpn.vpnUrl('not an ip'), 'https://tools.ignixip.com/api/vpncheck');
assert.strictEqual(vpn.lookupHref('203.0.113.10'), share.homepageQuery('ip', '203.0.113.10'));
assert.strictEqual(vpn.lookupHref('203.0.113.10'), '/?tab=ip&ip=203.0.113.10&full=1');
assert.strictEqual(vpn.lookupHref('2001:DB8::1'), share.homepageQuery('ip', '2001:DB8::1'));
assert.strictEqual(vpn.lookupHref('<script>'), '');

assert.strictEqual(vpn.randomToken(function () { return 0; }), '0000000000000000');
assert.strictEqual(vpn.randomToken(function () { return 255; }), 'ffffffffffffffff');
assert.ok(/^[a-f0-9]{16}$/.test(vpn.randomToken()));
assert.deepStrictEqual(vpn.probeUrls('abcdabcdabcdabcd'), [
    'https://abcdabcdabcdabcd-1.dl.ignixip.com/',
    'https://abcdabcdabcdabcd-2.dl.ignixip.com/',
    'https://abcdabcdabcdabcd-3.dl.ignixip.com/',
    'https://abcdabcdabcdabcd-4.dl.ignixip.com/',
    'https://abcdabcdabcdabcd-5.dl.ignixip.com/',
    'https://abcdabcdabcdabcd-6.dl.ignixip.com/'
]);
assert.strictEqual(vpn.probeUrl('ABCDABCDABCDABCD', 1), '');
assert.strictEqual(vpn.probeUrl('abcdabcdabcdabcd', 7), '');
assert.strictEqual(vpn.dnsResultUrl('abcdabcdabcdabcd'), 'https://tools.ignixip.com/api/dnsleak/abcdabcdabcdabcd');
assert.strictEqual(vpn.dnsResultUrl('nope'), '');

var mullvad = vpn.assessIp(ipPayload());
assert.strictEqual(mullvad.status, 'ok');
assert.strictEqual(mullvad.verdict, 'vpn');
assert.strictEqual(mullvad.text, 'Sites will likely think this is a VPN.');
assert.ok(mullvad.explanation.indexOf('Mullvad') !== -1);
assert.strictEqual(mullvad.showGuide, true);
var mullvadHtml = vpn.renderIp(mullvad);
assert.ok(mullvadHtml.indexOf('data-status="ok"') !== -1);
assert.ok(mullvadHtml.indexOf('data-ip-verdict="vpn"') !== -1);
assert.ok(mullvadHtml.indexOf('203.0.113.10') !== -1);
assert.ok(mullvadHtml.indexOf('Mullvad VPN AB') !== -1);
assert.ok(mullvadHtml.indexOf('AS9009') !== -1);
assert.ok(mullvadHtml.indexOf('Sweden') !== -1);
assert.ok(mullvadHtml.indexOf('href="/?tab=ip&amp;ip=203.0.113.10&amp;full=1"') !== -1);
assert.ok(mullvadHtml.indexOf('href="/guides/why-is-my-vpn-ip-blacklisted/"') !== -1);
assert.strictEqual(mullvadHtml.indexOf('<script'), -1);

var sameDns = vpn.assessDns(mullvad, { token: 'abcdabcdabcdabcd', count: 1, resolvers: [resolver()] });
assert.strictEqual(sameDns.status, 'ok');
assert.strictEqual(sameDns.text, 'No DNS leak.');
assert.strictEqual(sameDns.resolvers[0].kind, 'same');
assert.ok(vpn.renderDns(sameDns).indexOf('Same network') !== -1);

var asnOnly = vpn.assessDns(mullvad, {
    resolvers: [resolver({ asn: '9009', org: 'Some other label' })]
});
assert.strictEqual(asnOnly.status, 'ok');
assert.strictEqual(asnOnly.resolvers[0].kind, 'same');

var providerMatch = vpn.assessDns(vpn.assessIp(ipPayload({ asn: 'AS16276', org: 'OVH SAS' })), {
    resolvers: [resolver({ ip: '198.51.100.8', asn: 'AS198093', org: 'Mullvad VPN AB' })]
});
assert.strictEqual(providerMatch.resolvers[0].kind, 'same');
assert.strictEqual(providerMatch.status, 'ok');

var cloudflare = vpn.assessDns(mullvad, {
    resolvers: [resolver({ ip: '1.1.1.1', asn: 'AS13335', org: 'Cloudflare, Inc.', country: 'Australia', ptr: 'one.one.one.one' })]
});
assert.strictEqual(cloudflare.status, 'ok');
assert.strictEqual(cloudflare.resolvers[0].kind, 'public');
assert.strictEqual(cloudflare.resolvers[0].note, 'Cloudflare');
assert.ok(cloudflare.explanation.indexOf('Cloudflare, Inc. is a chosen DNS provider') !== -1);
assert.ok(vpn.renderDns(cloudflare).indexOf('one.one.one.one') !== -1);

var google = vpn.assessDns(mullvad, {
    resolvers: [resolver({ ip: '8.8.8.8', asn: '15169', org: 'Google LLC' })]
});
assert.strictEqual(google.status, 'ok');
assert.strictEqual(google.resolvers[0].note, 'Google');

var quad9 = vpn.assessDns(mullvad, {
    resolvers: [resolver({ ip: '9.9.9.9', asn: 'AS19281', org: 'Quad9' })]
});
assert.strictEqual(quad9.status, 'ok');
assert.strictEqual(quad9.resolvers[0].note, 'Quad9');

var bothPublic = vpn.assessDns(mullvad, {
    resolvers: [
        resolver({ ip: '1.1.1.1', asn: 'AS13335', org: 'Cloudflare, Inc.' }),
        resolver({ ip: '9.9.9.9', asn: 'AS19281', org: 'Quad9' })
    ]
});
assert.strictEqual(bothPublic.status, 'ok');
assert.ok(bothPublic.explanation.indexOf('Cloudflare, Inc. and Quad9 are chosen DNS providers') !== -1);

var fiber = vpn.assessDns(mullvad, {
    resolvers: [resolver({ ip: '192.0.2.20', asn: 'AS16591', org: 'Google Fiber LLC', country: 'United States', ptr: '' })]
});
assert.strictEqual(fiber.status, 'issue');
assert.strictEqual(fiber.text, 'DNS leak.');
assert.strictEqual(fiber.resolvers[0].kind, 'leak');
assert.ok(fiber.explanation.indexOf('Google Fiber LLC') !== -1);
assert.ok(fiber.explanation.indexOf('Mullvad VPN AB') !== -1);

var comcast = vpn.assessDns(mullvad, {
    resolvers: [resolver({
        ip: '198.51.100.53',
        asn: 'AS7922',
        org: 'Comcast Cable Communications, LLC',
        country: 'United States',
        ptr: 'dns.example'
    })]
});
assert.strictEqual(comcast.status, 'issue');
assert.ok(comcast.explanation.indexOf('home ISP') !== -1);
var comcastHtml = vpn.renderDns(comcast);
assert.ok(comcastHtml.indexOf('data-dns="leak"') !== -1);
assert.ok(comcastHtml.indexOf('198.51.100.53') !== -1);
assert.ok(comcastHtml.indexOf('AS7922') !== -1);
assert.ok(comcastHtml.indexOf('Comcast Cable Communications, LLC') !== -1);
assert.strictEqual(comcastHtml.indexOf('<img'), -1);

var injected = vpn.assessDns(mullvad, {
    resolvers: [resolver({
        ip: '198.51.100.54',
        asn: 'AS7922',
        org: '<img src=x onerror=alert(1)>',
        ptr: '<script>alert(1)</script>'
    })]
});
var injectedHtml = vpn.renderDns(injected);
assert.strictEqual(injectedHtml.indexOf('<img'), -1);
assert.strictEqual(injectedHtml.indexOf('<script'), -1);
assert.ok(injectedHtml.indexOf('&lt;img') !== -1);

var mixed = vpn.assessDns(mullvad, {
    count: 99,
    resolvers: [
        resolver(),
        resolver({ ip: '198.51.100.53', asn: 'AS7922', org: 'Comcast Cable Communications, LLC' }),
        resolver()
    ]
});
assert.strictEqual(mixed.status, 'issue');
assert.strictEqual(mixed.resolvers.length, 2);

var unnamed = vpn.assessDns(mullvad, {
    resolvers: [{ ip: '203.0.113.9', asn: '', org: '', country: '', ptr: '' }]
});
assert.strictEqual(unnamed.status, 'incomplete');
assert.notStrictEqual(unnamed.text, 'DNS leak.');

var noResolvers = vpn.assessDns(mullvad, { token: 'abcdabcdabcdabcd', count: 0, resolvers: [] });
assert.strictEqual(noResolvers.status, 'incomplete');
assert.ok(noResolvers.explanation.indexOf('not a leak') !== -1);

assert.strictEqual(vpn.assessDns(mullvad, null).status, 'unavailable');
assert.strictEqual(vpn.assessDns(mullvad, { count: 1 }).text, vpn.UNAVAILABLE);
assert.strictEqual(vpn.assessIp(null).status, 'unavailable');
assert.strictEqual(vpn.assessIp({ verdict: 'vpn', ip: 'nope' }).status, 'unavailable');
assert.strictEqual(vpn.assessIp({ verdict: 'proxy', ip: '203.0.113.10' }).status, 'unavailable');
var downHtml = vpn.renderIp(vpn.assessIp(null));
assert.ok(downHtml.indexOf(vpn.UNAVAILABLE) !== -1);
assert.strictEqual(downHtml.indexOf('203.0.113.10'), -1);
assert.strictEqual(downHtml.indexOf('why-is-my-vpn-ip-blacklisted'), -1);

var home = vpn.assessIp(ipPayload({
    ip: '198.51.100.20',
    asn: 'AS7922',
    org: 'Comcast Cable Communications, LLC',
    country: 'United States',
    is_tor: false,
    is_hosting: false,
    is_known_vpn: false,
    vpn_provider: null,
    verdict: 'residential'
}));
assert.strictEqual(home.status, 'issue');
assert.strictEqual(home.text, 'Sites will likely think this is a home connection.');
assert.strictEqual(home.showGuide, false);
var homeDns = vpn.assessDns(home, {
    resolvers: [resolver({ ip: '198.51.100.53', asn: 'AS7922', org: 'Comcast Cable Communications, LLC' })]
});
assert.strictEqual(homeDns.status, 'ok');
assert.strictEqual(homeDns.text, 'No DNS leak.');
var homeOther = vpn.assessDns(home, {
    resolvers: [resolver({ ip: '192.0.2.8', asn: 'AS6453', org: 'TATA Communications', country: 'India', ptr: '' })]
});
assert.strictEqual(homeOther.status, 'ok');
assert.ok(homeOther.explanation.indexOf('not reporting a DNS leak') !== -1);

var datacentre = vpn.assessIp(ipPayload({
    asn: 'AS16276',
    org: 'OVH SAS',
    is_known_vpn: false,
    vpn_provider: null,
    verdict: 'hosting'
}));
assert.strictEqual(datacentre.status, 'issue');
assert.strictEqual(datacentre.text, 'Sites will likely think this is a datacentre.');
assert.ok(vpn.renderIp(datacentre).indexOf('why-is-my-vpn-ip-blacklisted') !== -1);
assert.strictEqual(vpn.assessDns(datacentre, { resolvers: [resolver({ asn: 'AS16276', org: 'OVH SAS' })] }).status, 'ok');
assert.strictEqual(vpn.assessDns(datacentre, {
    resolvers: [resolver({ ip: '198.51.100.53', asn: 'AS7922', org: 'Comcast Cable Communications, LLC' })]
}).status, 'issue');

var tor = vpn.assessIp(ipPayload({
    ip: '203.0.113.80',
    asn: 'AS60729',
    org: 'Example Tor network',
    country: 'Germany',
    is_tor: true,
    is_known_vpn: false,
    vpn_provider: null,
    verdict: 'tor'
}));
assert.strictEqual(tor.status, 'ok');
assert.strictEqual(tor.text, 'Sites will likely think this is Tor.');
assert.ok(vpn.renderIp(tor).indexOf('why-is-my-vpn-ip-blacklisted') !== -1);
var torDns = vpn.assessDns(tor, {
    resolvers: [resolver({ ip: '9.9.9.9', asn: 'AS19281', org: 'Quad9', country: 'Switzerland', ptr: 'dns9.quad9.net' })]
});
assert.strictEqual(torDns.status, 'ok');
var torLeak = vpn.assessDns(tor, {
    resolvers: [resolver({ ip: '198.51.100.53', asn: 'AS7922', org: 'Comcast Cable Communications, LLC' })]
});
assert.strictEqual(torLeak.status, 'issue');

var unknown = vpn.assessIp(ipPayload({ verdict: 'unknown', is_known_vpn: null, vpn_provider: null }));
assert.strictEqual(unknown.status, 'incomplete');
assert.strictEqual(vpn.assessDns(unknown, { resolvers: [resolver({ ip: '1.1.1.1', asn: 'AS13335', org: 'Cloudflare, Inc.' })] }).status, 'ok');
assert.strictEqual(vpn.assessDns(unknown, {
    resolvers: [resolver({ ip: '198.51.100.53', asn: 'AS7922', org: 'Comcast Cable Communications, LLC' })]
}).status, 'incomplete');

var dnsDown = vpn.assessDns(null, null);
assert.strictEqual(dnsDown.status, 'unavailable');
assert.strictEqual(vpn.assessDns(mullvad, {
    resolvers: [{ ip: '1.1.1.1', asn: 'AS13335', org: 'Cloudflare, Inc.' }]
}).status, 'ok');

assert.strictEqual(vpn.webrtcStatus('ok'), 'ok');
assert.strictEqual(vpn.webrtcStatus('blocked'), 'ok');
assert.strictEqual(vpn.webrtcStatus('leak'), 'issue');
assert.strictEqual(vpn.webrtcStatus('unknown'), 'incomplete');
assert.strictEqual(vpn.webrtcStatus(''), 'pending');

assert.strictEqual(vpn.summarize({ ip: 'ok', dns: 'ok', webrtc: 'ok' }).text, 'Looks private');
assert.strictEqual(vpn.summarize({ ip: 'ok', dns: 'ok', webrtc: 'ok' }).summary, 'private');
assert.strictEqual(vpn.summarize({ ip: tor.status, dns: torDns.status, webrtc: 'ok' }).text, 'Looks private');
assert.strictEqual(vpn.summarize({ ip: 'ok', dns: 'issue', webrtc: 'ok' }).text, 'Some issues found');
assert.strictEqual(vpn.summarize({ ip: 'issue', dns: 'ok', webrtc: 'ok' }).text, 'Some issues found');
assert.strictEqual(vpn.summarize({ ip: 'ok', dns: 'ok', webrtc: 'issue' }).text, 'Some issues found');
assert.strictEqual(vpn.summarize({ ip: 'issue', dns: 'unavailable', webrtc: 'incomplete' }).text, 'Some issues found');
assert.strictEqual(vpn.summarize({ ip: 'unavailable', dns: 'unavailable', webrtc: 'ok' }).text, "Couldn't complete");
assert.strictEqual(vpn.summarize({ ip: 'unavailable', dns: 'unavailable', webrtc: 'unavailable' }).summary, 'incomplete');
assert.strictEqual(vpn.summarize({ ip: 'incomplete', dns: 'ok', webrtc: 'blocked' === 'blocked' ? 'ok' : 'ok' }).text, "Couldn't complete");
assert.strictEqual(vpn.summarize({ ip: 'ok', dns: 'ok', webrtc: vpn.webrtcStatus('blocked') }).text, 'Looks private');
var summaryHtml = vpn.renderSummary(vpn.summarize({ ip: 'ok', dns: 'issue', webrtc: 'ok' }));
assert.ok(summaryHtml.indexOf('data-summary="issues"') !== -1);
assert.ok(summaryHtml.indexOf('Some issues found') !== -1);
assert.strictEqual(summaryHtml.indexOf('<script'), -1);

var root = path.join(__dirname, '..');
var page = fs.readFileSync(path.join(root, 'tools', 'vpn-check', 'index.html'), 'utf8');
assert.ok(page.indexOf('VPN check') !== -1);
assert.ok(page.indexOf('id="vpn-check"') !== -1);
assert.ok(page.indexOf('id="vpn-summary"') !== -1);
assert.ok(page.indexOf('id="webrtc-leak"') !== -1);
assert.ok(page.indexOf('src="/webrtc-leak.js"') !== -1);
assert.ok(page.indexOf('src="/vpn-check.js"') !== -1);
assert.ok(page.indexOf('src="/webrtc-leak.js"') < page.indexOf('src="/vpn-check.js"'));
assert.ok(page.indexOf('href="/tools/webrtc-leak-test/"') !== -1);
assert.ok(page.indexOf('href="/guides/why-is-my-vpn-ip-blacklisted/"') !== -1);
assert.ok(page.indexOf('href="/my-ip.html"') !== -1);
assert.ok(page.indexOf('stun.l.google.com:19302') !== -1);
assert.ok(page.indexOf('stun.cloudflare.com:3478') !== -1);
assert.ok(page.indexOf('api.ipify.org') !== -1);
assert.ok(page.indexOf('tools.ignixip.com/api/vpncheck') !== -1);
assert.ok(page.indexOf('tools.ignixip.com/api/dnsleak/') !== -1);
assert.ok(page.indexOf('dl.ignixip.com') !== -1);
assert.ok(page.indexOf('10 minutes') !== -1);
assert.ok(page.indexOf('does not add a tracker') !== -1);
assert.strictEqual(page.indexOf('analytics.ignix.co.uk'), -1);
assert.strictEqual(page.toLowerCase().indexOf('spamhaus'), -1);
assert.ok(page.indexOf('href="/tools/vpn-check/"') !== -1);

var webrtcPage = fs.readFileSync(path.join(root, 'tools', 'webrtc-leak-test', 'index.html'), 'utf8');
assert.ok(webrtcPage.indexOf('href="/tools/vpn-check/"') !== -1);
assert.ok(webrtcPage.indexOf('src="/webrtc-leak.js"') !== -1);

['index.html', 'watch/index.html', 'privacy/index.html', 'my-ip.html'].forEach(function (rel) {
    var text = fs.readFileSync(path.join(root, rel), 'utf8');
    assert.ok(text.indexOf('href="/tools/vpn-check/"') !== -1, rel);
    assert.ok(text.indexOf('href="/tools/webrtc-leak-test/"') !== -1, rel);
});
var sitemap = fs.readFileSync(path.join(root, 'sitemap.xml'), 'utf8');
assert.ok(sitemap.indexOf('https://ignixip.com/tools/vpn-check/') !== -1);
assert.ok(sitemap.indexOf('https://ignixip.com/tools/webrtc-leak-test/') !== -1);
var ipPage = fs.readFileSync(path.join(root, 'ip', '8.8.8.8', 'index.html'), 'utf8');
assert.ok(ipPage.indexOf('href="/tools/vpn-check/"') !== -1);

console.log('vpn check tests ok');
