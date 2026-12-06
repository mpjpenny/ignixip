#!/usr/bin/env node
'use strict';
// Run after: python3 scripts/build_pages.py

var assert = require('assert');
var fs = require('fs');
var path = require('path');
var leak = require('../webrtc-leak.js');
var share = require('../share.js');

function candidate(type, address, protocol) {
    return {
        candidate: 'candidate:1 1 ' + (protocol || 'udp') + ' 1686052607 ' + address + ' 9 typ ' + type,
        type: type,
        address: address,
        protocol: protocol || 'udp'
    };
}

assert.strictEqual(leak.VERDICT.ok, 'No leak');
assert.strictEqual(leak.VERDICT.leak, 'Possible leak: WebRTC shows a different public IP');
assert.strictEqual(leak.VERDICT.blocked, 'WebRTC blocked/disabled');
assert.deepStrictEqual(leak.STUN, ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478']);
assert.strictEqual(leak.SITE_IP_URL, 'https://api.ipify.org?format=json');

assert.strictEqual(leak.lookupHref('8.8.8.8'), share.homepageQuery('ip', '8.8.8.8'));
assert.strictEqual(leak.lookupHref('8.8.8.8'), '/?tab=ip&ip=8.8.8.8&full=1');
assert.strictEqual(leak.lookupHref('2001:DB8::1'), share.homepageQuery('ip', leak.displayAddress('2001:DB8::1')));
assert.strictEqual(leak.lookupHref('::ffff:8.8.8.8'), '/?tab=ip&ip=8.8.8.8&full=1');
assert.strictEqual(leak.lookupHref('not an ip'), '');
assert.strictEqual(leak.sameAddress('2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001'), true);
assert.strictEqual(leak.sameAddress('::ffff:203.0.113.8', '203.0.113.8'), true);
assert.strictEqual(leak.sameAddress('203.0.113.8', '203.0.113.9'), false);

var srflx = leak.parseCandidate(candidate('srflx', '203.0.113.9'));
assert.strictEqual(srflx.kind, 'public');
assert.strictEqual(srflx.address, '203.0.113.9');
assert.strictEqual(leak.parseCandidate('candidate:1 1 udp 1 2001:db8::5 9 typ srflx raddr :: rport 0').address, '2001:db8::5');
assert.strictEqual(leak.parseCandidate(candidate('host', 'a1b2c3d4-e5f6-7890-abcd-ef1234567890.local')).kind, 'mdns');
assert.strictEqual(leak.parseCandidate(candidate('host', '192.168.1.20')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', '10.1.2.3')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', '172.16.0.1')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', '172.31.255.255')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', '172.32.0.1')).kind, 'public');
assert.strictEqual(leak.parseCandidate(candidate('srflx', '100.64.0.1')).kind, 'public');
assert.strictEqual(leak.parseCandidate(candidate('host', '169.254.1.1')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', '127.0.0.1')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', 'fe80::1')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('host', 'fd00::1')).kind, 'local');
assert.strictEqual(leak.parseCandidate(candidate('srflx', '2001:db8::9')).kind, 'public');
assert.strictEqual(leak.parseCandidate(candidate('host', '08.8.8.8')), null);
assert.strictEqual(leak.parseCandidate(candidate('host', '1.2.3.4<script>')), null);
assert.strictEqual(leak.parseCandidate('candidate:1 1 udp 1 198.51.100.4 9 typ relay').kind, 'relay');
assert.strictEqual(leak.parseCandidate({ candidate: '', type: '', address: '' }), null);
assert.strictEqual(leak.parseCandidate('a=candidate:1 1 UDP 2130706431 10.1.1.1 8998 typ host').kind, 'local');

var matched = leak.assess([
    candidate('srflx', '203.0.113.8'),
    candidate('srflx', '203.0.113.8'),
    candidate('host', 'abcd.local')
], '203.0.113.8');
assert.strictEqual(matched.verdict, 'ok');
assert.strictEqual(matched.text, 'No leak');
assert.strictEqual(matched.publicIps.length, 1);
assert.strictEqual(matched.mdns.length, 1);

var leaked = leak.assess([
    candidate('srflx', '198.51.100.20'),
    candidate('host', '192.168.0.5'),
    candidate('host', 'uuid.local')
], '203.0.113.10');
assert.strictEqual(leaked.verdict, 'leak');
assert.strictEqual(leaked.text, leak.VERDICT.leak);
assert.ok(leak.renderResult(leaked).indexOf('/?tab=ip&amp;ip=198.51.100.20&amp;full=1') !== -1);
assert.ok(leak.renderResult(leaked).indexOf('Look up') !== -1);
assert.ok(leak.renderResult(leaked).indexOf('not a leak') !== -1);
assert.strictEqual(leak.renderResult(leaked).indexOf('<script'), -1);

var mdnsOnly = leak.assess([candidate('host', 'uuid.local')], '203.0.113.10');
assert.strictEqual(mdnsOnly.verdict, 'ok');
assert.strictEqual(mdnsOnly.publicIps.length, 0);

var privateOnly = leak.assess([candidate('host', '10.0.0.4')], '203.0.113.10');
assert.strictEqual(privateOnly.verdict, 'ok');

var publicHost = leak.assess([candidate('host', '198.51.100.7')], '203.0.113.10');
assert.strictEqual(publicHost.verdict, 'leak');

var extraV6 = leak.assess([
    candidate('srflx', '203.0.113.10'),
    candidate('srflx', '2001:db8::20')
], '203.0.113.10');
assert.strictEqual(extraV6.verdict, 'leak');

var mapped = leak.assess([candidate('srflx', '::ffff:203.0.113.10')], '203.0.113.10');
assert.strictEqual(mapped.verdict, 'ok');

var blocked = leak.assess([], '203.0.113.10');
assert.strictEqual(blocked.verdict, 'blocked');
assert.strictEqual(blocked.text, 'WebRTC blocked/disabled');

var relayOnly = leak.assess([candidate('relay', '203.0.113.50')], '203.0.113.10');
assert.strictEqual(relayOnly.verdict, 'ok');
assert.strictEqual(relayOnly.publicIps.length, 0);

var unknown = leak.assess([candidate('srflx', '203.0.113.10')], '');
assert.strictEqual(unknown.verdict, 'unknown');
assert.ok(unknown.text.indexOf('could not read') !== -1);
assert.notStrictEqual(unknown.text, leak.VERDICT.ok);
assert.notStrictEqual(unknown.text, leak.VERDICT.leak);

var root = path.join(__dirname, '..');
var page = fs.readFileSync(path.join(root, 'tools', 'webrtc-leak-test', 'index.html'), 'utf8');
assert.ok(page.indexOf('WebRTC leak test') !== -1);
assert.ok(page.indexOf('id="webrtc-leak"') !== -1);
assert.ok(page.indexOf('src="/webrtc-leak.js"') !== -1);
assert.ok(page.indexOf('stun.l.google.com:19302') !== -1);
assert.ok(page.indexOf('stun.cloudflare.com:3478') !== -1);
assert.ok(page.indexOf('api.ipify.org') !== -1);
assert.ok(page.indexOf('href="/guides/why-is-my-vpn-ip-blacklisted/"') !== -1);
assert.ok(page.indexOf('href="/my-ip.html"') !== -1);
assert.ok(page.indexOf('href="/tools/webrtc-leak-test/"') !== -1);
assert.strictEqual(page.indexOf('analytics.ignix.co.uk'), -1);
assert.strictEqual(page.toLowerCase().indexOf('spamhaus'), -1);
assert.ok(page.indexOf('Nothing from this test is sent to ignixip.') !== -1);

['index.html', 'watch/index.html', 'privacy/index.html', 'my-ip.html'].forEach(function (rel) {
    var text = fs.readFileSync(path.join(root, rel), 'utf8');
    assert.ok(text.indexOf('href="/tools/webrtc-leak-test/"') !== -1, rel);
});
var sitemap = fs.readFileSync(path.join(root, 'sitemap.xml'), 'utf8');
assert.ok(sitemap.indexOf('https://ignixip.com/tools/webrtc-leak-test/') !== -1);
var ipPage = fs.readFileSync(path.join(root, 'ip', '8.8.8.8', 'index.html'), 'utf8');
assert.ok(ipPage.indexOf('href="/tools/webrtc-leak-test/"') !== -1);

console.log('webrtc tests ok');
