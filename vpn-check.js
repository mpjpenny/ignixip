/* VPN check: public address, DNS leak comparison, and the WebRTC test.
   Node can require this file for the verdict logic. The WebRTC card is webrtc-leak.js. */
(function (root) {
    'use strict';

    var UNAVAILABLE = 'This check is temporarily unavailable';
    var API_ORIGIN = 'https://tools.ignixip.com';
    var DNS_WAIT_MS = 2000;
    var API_TIMEOUT_MS = 8000;
    var PROBE_TIMEOUT_MS = 1500;
    var WEBRTC_TIMEOUT_MS = 12000;
    var SUMMARY = {
        private: {
            text: 'Looks private',
            detail: 'The public address is a VPN or Tor exit, DNS is not leaking to another network, and WebRTC is not showing a different public IP.'
        },
        issues: {
            text: 'Some issues found',
            detail: 'At least one check found a home connection, a datacentre address that is not a known VPN, a DNS leak, or a different public IP from WebRTC. The cards say which.'
        },
        incomplete: {
            text: "Couldn't complete",
            detail: 'A check did not finish, so this page will not call the connection private.'
        }
    };
    var PENDING = { summary: 'pending', text: 'Checking this connection…', detail: '' };
    var PUBLIC_DNS = [
        { name: 'Cloudflare', asns: ['13335'], names: ['cloudflare'], ips: ['1.1.1.1', '1.0.0.1'] },
        { name: 'Google', asns: ['15169'], names: ['google'], ips: ['8.8.8.8', '8.8.4.4'] },
        { name: 'Quad9', asns: ['19281'], names: ['quad9'], ips: ['9.9.9.9', '149.112.112.112'] },
        { name: 'OpenDNS', asns: ['36692'], names: ['opendns'], ips: ['208.67.222.222', '208.67.220.220'] },
        { name: 'NextDNS', asns: [], names: ['nextdns'], ips: [] },
        { name: 'Control D', asns: [], names: ['control d', 'controld'], ips: ['76.76.2.0', '76.76.10.0'] },
        { name: 'AdGuard', asns: [], names: ['adguard'], ips: ['94.140.14.14', '94.140.15.15'] },
        { name: 'Mullvad', asns: ['198093'], names: ['mullvad'], ips: [] },
        { name: 'CleanBrowsing', asns: [], names: ['cleanbrowsing'], ips: ['185.228.168.9', '185.228.168.168'] }
    ];
    var GENERIC_ORG = {
        communications: 1, communication: 1, network: 1, networks: 1, telecom: 1,
        telecommunications: 1, limited: 1, llc: 1, inc: 1, ltd: 1, gmbh: 1, ag: 1,
        ab: 1, sa: 1, sas: 1, bv: 1, plc: 1, services: 1, service: 1, internet: 1,
        broadband: 1, cable: 1, company: 1, corporation: 1, corp: 1, the: 1, and: 1,
        co: 1, vpn: 1, hosting: 1, cloud: 1, digital: 1, online: 1, group: 1,
        international: 1, technologies: 1, technology: 1, systems: 1
    };

    function esc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function isIPv4(value) {
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return false;
        var parts = value.split('.');
        for (var i = 0; i < parts.length; i++) {
            if (parts[i].length > 1 && parts[i].charAt(0) === '0') return false;
            var n = Number(parts[i]);
            if (n > 255) return false;
        }
        return true;
    }

    function isHexGroup(group) {
        return /^[0-9a-f]{1,4}$/i.test(group);
    }

    function isIPv6(value) {
        if (!value || value.length > 45 || value.indexOf(':') === -1) return false;
        if (!/^[0-9a-f:]+$/i.test(value)) return false;
        if (value.indexOf(':::') !== -1) return false;
        var halves = value.split('::');
        if (halves.length > 2) return false;
        if (halves.length === 2) {
            var left = halves[0] ? halves[0].split(':') : [];
            var right = halves[1] ? halves[1].split(':') : [];
            if (left.length + right.length > 7) return false;
            var groups = left.concat(right);
            for (var i = 0; i < groups.length; i++) if (!isHexGroup(groups[i])) return false;
            return true;
        }
        var full = value.split(':');
        if (full.length !== 8) return false;
        for (var j = 0; j < full.length; j++) if (!isHexGroup(full[j])) return false;
        return true;
    }

    function safeIp(value) {
        var ip = String(value == null ? '' : value).trim();
        if (isIPv4(ip)) return ip;
        if (isIPv6(ip)) return ip.toLowerCase();
        return '';
    }

    function normalizeAsn(value) {
        var match = String(value == null ? '' : value).trim().replace(/\s+/g, '').match(/^(?:AS)?(\d{1,10})$/i);
        if (!match) return '';
        var n = Number(match[1]);
        if (!isFinite(n) || n < 1 || n > 4294967295) return '';
        return String(n);
    }

    function formatAsn(value) {
        var n = normalizeAsn(value);
        return n ? 'AS' + n : '';
    }

    function foldOrg(value) {
        return String(value == null ? '' : value)
            .toLowerCase()
            .replace(/&/g, ' and ')
            .replace(/[^a-z0-9]+/g, ' ')
            .replace(/\s+/g, ' ')
            .trim();
    }

    function orgTokens(value) {
        return foldOrg(value).split(' ').filter(function (token) {
            return token.length >= 4 && !GENERIC_ORG[token];
        });
    }

    function sameOrg(a, b) {
        var left = foldOrg(a);
        var right = foldOrg(b);
        if (!left || !right) return false;
        if (left === right) return true;
        if (left.length >= 4 && (right.indexOf(left + ' ') === 0 || left.indexOf(right + ' ') === 0)) return true;
        if (right.length >= 4 && left.indexOf(right + ' ') === 0) return true;
        var lt = orgTokens(a);
        var rt = orgTokens(b);
        for (var i = 0; i < lt.length; i++) {
            if (rt.indexOf(lt[i]) !== -1) return true;
        }
        return false;
    }

    function orgHasName(org, name) {
        var folded = foldOrg(org);
        var needle = foldOrg(name);
        if (!folded || !needle) return false;
        if (folded === needle) return true;
        if (folded.indexOf(needle + ' ') === 0) return true;
        if (folded.indexOf(' ' + needle + ' ') !== -1) return true;
        if (folded.length > needle.length && folded.indexOf(' ' + needle) === folded.length - needle.length - 1) return true;
        return false;
    }

    function publicDnsName(resolver) {
        var asn = normalizeAsn(resolver && resolver.asn);
        var ip = safeIp(resolver && resolver.ip);
        var org = foldOrg(resolver && resolver.org);
        var i;
        for (i = 0; i < PUBLIC_DNS.length; i++) {
            var byNet = PUBLIC_DNS[i];
            if (asn && byNet.asns.indexOf(asn) !== -1) return byNet.name;
            if (ip && byNet.ips.indexOf(ip) !== -1) return byNet.name;
        }
        for (i = 0; i < PUBLIC_DNS.length; i++) {
            var byName = PUBLIC_DNS[i];
            if (byName.name === 'Google' && org.indexOf('fiber') !== -1) continue;
            for (var n = 0; n < byName.names.length; n++) {
                if (orgHasName(org, byName.names[n])) return byName.name;
            }
        }
        return '';
    }

    function lookupHref(ip) {
        var shown = safeIp(ip);
        if (!shown) return '';
        return '/?tab=ip&ip=' + encodeURIComponent(shown) + '&full=1';
    }

    function vpnUrl(ip) {
        var base = API_ORIGIN + '/api/vpncheck';
        if (ip == null || ip === '') return base;
        var shown = safeIp(ip);
        if (!shown) return base;
        return base + '?ip=' + encodeURIComponent(shown);
    }

    function probeUrl(token, n) {
        if (!/^[a-f0-9]{16}$/.test(String(token || ''))) return '';
        var index = Number(n);
        if (index < 1 || index > 6) return '';
        return 'https://' + token + '-' + index + '.dl.ignixip.com/';
    }

    function probeUrls(token) {
        var out = [];
        for (var n = 1; n <= 6; n++) {
            var url = probeUrl(token, n);
            if (url) out.push(url);
        }
        return out;
    }

    function dnsResultUrl(token) {
        if (!/^[a-f0-9]{16}$/.test(String(token || ''))) return '';
        return API_ORIGIN + '/api/dnsleak/' + token;
    }

    function randomToken(rng) {
        var alphabet = '0123456789abcdef';
        var bytes = [];
        var i;
        if (typeof rng === 'function') {
            for (i = 0; i < 8; i++) bytes.push(rng(i) & 255);
        } else if (root.crypto && typeof root.crypto.getRandomValues === 'function') {
            var buf = new Uint8Array(8);
            root.crypto.getRandomValues(buf);
            for (i = 0; i < buf.length; i++) bytes.push(buf[i]);
        } else {
            for (i = 0; i < 8; i++) bytes.push(Math.floor(Math.random() * 256));
        }
        var out = '';
        for (i = 0; i < bytes.length; i++) {
            out += alphabet[bytes[i] >> 4];
            out += alphabet[bytes[i] & 15];
        }
        return out;
    }

    function readVersion(value) {
        if (value === 4 || value === '4') return 4;
        if (value === 6 || value === '6') return 6;
        var text = String(value == null ? '' : value).trim().toLowerCase();
        if (text === 'ipv4') return 4;
        if (text === 'ipv6') return 6;
        return 0;
    }

    function ipUnavailable() {
        return {
            status: 'unavailable',
            verdict: '',
            text: UNAVAILABLE,
            explanation: 'The public-address check did not answer, so this card has nothing to report. The other checks still run.',
            ip: '',
            version: 0,
            asn: '',
            org: '',
            country: '',
            vpn_provider: '',
            showGuide: false
        };
    }

    function assessIp(payload) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return ipUnavailable();
        var verdict = String(payload.verdict || '');
        if (verdict !== 'residential' && verdict !== 'hosting' && verdict !== 'vpn' && verdict !== 'tor' && verdict !== 'unknown') {
            return ipUnavailable();
        }
        var ip = safeIp(payload.ip);
        if (!ip) return ipUnavailable();
        var provider = typeof payload.vpn_provider === 'string' ? payload.vpn_provider.trim() : '';
        var org = payload.org == null ? '' : String(payload.org).trim();
        var country = payload.country == null ? '' : String(payload.country).trim();
        var asn = payload.asn == null ? '' : String(payload.asn);
        var named = provider ? ' Named as ' + provider + '.' : '';
        var status = 'ok';
        var text = '';
        var explanation = '';
        if (verdict === 'vpn') {
            text = 'Sites will likely think this is a VPN.';
            explanation = 'This address is a known VPN exit.' + named + ' It is not a home connection.';
        } else if (verdict === 'tor') {
            text = 'Sites will likely think this is Tor.';
            explanation = 'This address is a Tor exit. Sites see Tor, not a home connection.';
        } else if (verdict === 'residential') {
            status = 'issue';
            text = 'Sites will likely think this is a home connection.';
            explanation = 'This address looks like a residential ISP, not a VPN, datacentre, or Tor exit. If a VPN should be covering this browser, it is not the path this check sees.';
        } else if (verdict === 'hosting') {
            status = 'issue';
            text = 'Sites will likely think this is a datacentre.';
            explanation = 'This address is on a hosting network and was not identified as a known VPN. Sites often treat a datacentre address as a proxy.';
        } else {
            status = 'incomplete';
            text = 'This check could not tell what sites will think.';
            explanation = 'The lookup did not classify this address as a home connection, a VPN, a datacentre, or Tor.';
        }
        return {
            status: status,
            verdict: verdict,
            text: text,
            explanation: explanation,
            ip: ip,
            version: readVersion(payload.version),
            asn: asn,
            org: org,
            country: country,
            vpn_provider: provider,
            showGuide: verdict === 'vpn' || verdict === 'hosting' || verdict === 'tor'
        };
    }

    function sameNetwork(ip, resolver) {
        if (!ip || ip.status === 'unavailable') return false;
        var left = normalizeAsn(ip.asn);
        var right = normalizeAsn(resolver.asn);
        if (left && right && left === right) return true;
        if (sameOrg(ip.org, resolver.org)) return true;
        if (sameOrg(ip.vpn_provider, resolver.org)) return true;
        return false;
    }

    function classifyResolver(ip, resolver) {
        if (sameNetwork(ip, resolver)) return { kind: 'same', note: 'Same network' };
        var known = publicDnsName(resolver);
        if (known) return { kind: 'public', note: known };
        var asn = normalizeAsn(resolver.asn);
        var org = foldOrg(resolver.org);
        if (!asn && !org) return { kind: 'unknown', note: 'No network name' };
        var verdict = ip && ip.verdict;
        if (verdict === 'vpn' || verdict === 'tor' || verdict === 'hosting') return { kind: 'leak', note: 'Different network' };
        if (verdict === 'residential') return { kind: 'other', note: 'Different network' };
        return { kind: 'uncompared', note: 'Not compared' };
    }

    function uniqueNames(items) {
        var names = [];
        items.forEach(function (item) {
            var name = String(item.org || '').trim() || item.note || item.ip;
            if (names.indexOf(name) === -1) names.push(name);
        });
        return names;
    }

    function joinNames(names) {
        if (names.length <= 1) return names[0] || '';
        if (names.length === 2) return names[0] + ' and ' + names[1];
        return names.slice(0, -1).join(', ') + ', and ' + names[names.length - 1];
    }

    function dnsCopy(rows, ip) {
        if (!rows.length) {
            return {
                status: 'incomplete',
                text: 'DNS check was inconclusive.',
                explanation: 'No resolvers were seen for this check. That is not a leak result. The lookup may not have recorded the name probes yet.'
            };
        }
        var leaks = rows.filter(function (row) { return row.kind === 'leak'; });
        if (leaks.length) {
            var exit = (ip && (String(ip.org || '').trim() || String(ip.vpn_provider || '').trim())) || 'your public address';
            var leakNames = uniqueNames(leaks);
            return {
                status: 'issue',
                text: 'DNS leak.',
                explanation: joinNames(leakNames) + (leakNames.length > 1 ? ' are' : ' is') + ' on a different network from ' + exit + '. On a VPN, that usually means your home ISP is still resolving names. A resolver that matches the VPN, or a chosen DNS provider such as Cloudflare, Google, or Quad9, is not a leak.'
            };
        }
        var unresolved = rows.filter(function (row) { return row.kind === 'unknown' || row.kind === 'uncompared'; });
        if (unresolved.length) {
            return {
                status: 'incomplete',
                text: 'DNS check was inconclusive.',
                explanation: 'This page could not compare every resolver with your public address, so it will not call this a DNS leak.'
            };
        }
        var kinds = {};
        rows.forEach(function (row) { kinds[row.kind] = true; });
        var explanation;
        if (kinds.other) {
            explanation = 'A resolver is on a different network from your public address. This page calls that a DNS leak only when the public address is a VPN, a datacentre, or Tor. It is not reporting a DNS leak here.';
        } else if (kinds.same && kinds.public) {
            explanation = 'Each resolver either matches your public address network or is a chosen DNS provider such as Cloudflare, Google, or Quad9. That is not a DNS leak.';
        } else if (kinds.public) {
            var providerNames = uniqueNames(rows.filter(function (row) { return row.kind === 'public'; }));
            explanation = joinNames(providerNames) + (providerNames.length > 1 ? ' are chosen DNS providers' : ' is a chosen DNS provider') + ', not a home ISP. That is not a DNS leak.';
        } else {
            var network = ip && String(ip.org || '').trim();
            explanation = 'The resolvers are on the same network as your public address' + (network ? ' (' + network + ')' : '') + '. That is not a DNS leak.';
        }
        return { status: 'ok', text: 'No DNS leak.', explanation: explanation };
    }

    function assessDns(ip, payload) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !Array.isArray(payload.resolvers)) {
            return {
                status: 'unavailable',
                text: UNAVAILABLE,
                explanation: 'The DNS check did not answer, so this card has nothing to report. The other checks still run.',
                resolvers: []
            };
        }
        var rows = [];
        var seen = {};
        payload.resolvers.forEach(function (row) {
            if (!row || typeof row !== 'object') return;
            var addr = safeIp(row.ip);
            if (!addr || seen[addr]) return;
            seen[addr] = true;
            var item = {
                ip: addr,
                asn: row.asn == null ? '' : String(row.asn),
                org: row.org == null ? '' : String(row.org).trim(),
                country: row.country == null ? '' : String(row.country).trim(),
                ptr: row.ptr == null ? '' : String(row.ptr).trim()
            };
            var classified = classifyResolver(ip, item);
            item.kind = classified.kind;
            item.note = classified.note;
            rows.push(item);
        });
        var copy = dnsCopy(rows, ip);
        return {
            status: copy.status,
            text: copy.text,
            explanation: copy.explanation,
            resolvers: rows
        };
    }

    function webrtcStatus(verdict) {
        if (verdict === 'leak') return 'issue';
        if (verdict === 'ok' || verdict === 'blocked') return 'ok';
        if (verdict === 'unknown') return 'incomplete';
        if (verdict === 'pending' || verdict == null || verdict === '') return 'pending';
        return 'incomplete';
    }

    function summarize(parts) {
        var statuses = ['ip', 'dns', 'webrtc'].map(function (key) {
            var value = parts && parts[key];
            if (value === 'ok' || value === 'issue' || value === 'incomplete' || value === 'unavailable') return value;
            return 'incomplete';
        });
        if (statuses.indexOf('issue') !== -1) {
            return { summary: 'issues', text: SUMMARY.issues.text, detail: SUMMARY.issues.detail };
        }
        if (statuses.every(function (status) { return status === 'ok'; })) {
            return { summary: 'private', text: SUMMARY.private.text, detail: SUMMARY.private.detail };
        }
        return { summary: 'incomplete', text: SUMMARY.incomplete.text, detail: SUMMARY.incomplete.detail };
    }

    function renderSummary(result) {
        var summary = result && result.summary ? result.summary : 'pending';
        var html = '<div class="vpn-summary ' + esc(summary) + '" data-summary="' + esc(summary) + '" role="status">';
        html += '<p class="vpn-summary-title">' + esc(result && result.text ? result.text : PENDING.text) + '</p>';
        if (result && result.detail) html += '<p class="vpn-summary-detail">' + esc(result.detail) + '</p>';
        html += '</div>';
        return html;
    }

    function defRow(label, html) {
        return '<dt>' + esc(label) + '</dt><dd>' + html + '</dd>';
    }

    function renderIp(result) {
        var status = result && result.status ? result.status : 'unavailable';
        var html = '<div data-status="' + esc(status) + '"' + (result && result.verdict ? ' data-ip-verdict="' + esc(result.verdict) + '"' : '') + '>';
        html += '<p class="vpn-verdict ' + esc(status) + '">' + esc(result && result.text ? result.text : UNAVAILABLE) + '</p>';
        if (result && result.explanation) html += '<p class="vpn-explain">' + esc(result.explanation) + '</p>';
        if (result && result.ip) {
            var shown = result.ip + (result.version === 4 ? ' (IPv4)' : result.version === 6 ? ' (IPv6)' : '');
            var href = lookupHref(result.ip);
            var ipHtml = '<span class="leak-addr">' + esc(shown) + '</span>';
            if (href) ipHtml += ' <a href="' + esc(href) + '">Look up</a>';
            var rows = defRow('IP', ipHtml);
            if (result.org) rows += defRow('Organisation', esc(result.org));
            if (formatAsn(result.asn)) rows += defRow('ASN', esc(formatAsn(result.asn)));
            if (result.country) rows += defRow('Country', esc(result.country));
            if (result.vpn_provider) rows += defRow('Provider', esc(result.vpn_provider));
            html += '<dl class="vpn-dl">' + rows + '</dl>';
        }
        if (result && result.showGuide) {
            html += '<p class="vpn-note">Sites and mail servers often refuse a shared exit. <a href="/guides/why-is-my-vpn-ip-blacklisted/">Why a VPN IP is blacklisted</a>.</p>';
        }
        html += '</div>';
        return html;
    }

    function renderDns(result) {
        var status = result && result.status ? result.status : 'unavailable';
        var flag = status === 'issue' ? 'leak' : (status === 'ok' ? 'ok' : (status === 'incomplete' ? 'incomplete' : 'unavailable'));
        var html = '<div data-status="' + esc(status) + '" data-dns="' + flag + '">';
        html += '<p class="vpn-verdict ' + esc(status) + '">' + esc(result && result.text ? result.text : UNAVAILABLE) + '</p>';
        if (result && result.explanation) html += '<p class="vpn-explain">' + esc(result.explanation) + '</p>';
        var rows = result && result.resolvers ? result.resolvers : [];
        if (rows.length) {
            html += '<ul class="vpn-resolvers">';
            rows.forEach(function (item) {
                html += '<li class="vpn-resolver">';
                html += '<span class="leak-addr">' + esc(item.ip) + '</span>';
                if (item.org) html += '<span>' + esc(item.org) + '</span>';
                if (formatAsn(item.asn)) html += '<span>' + esc(formatAsn(item.asn)) + '</span>';
                if (item.country) html += '<span>' + esc(item.country) + '</span>';
                if (item.ptr) html += '<span class="vpn-ptr">' + esc(item.ptr) + '</span>';
                if (item.note) html += '<span class="vpn-tag">' + esc(item.note) + '</span>';
                html += '</li>';
            });
            html += '</ul>';
        }
        html += '</div>';
        return html;
    }

    function delay(ms) {
        return new Promise(function (resolve) { setTimeout(resolve, ms); });
    }

    function fetchJson(url, timeoutMs) {
        var fetchFn = root.fetch;
        if (typeof fetchFn !== 'function') return Promise.reject(new Error('no fetch'));
        var ctrl = typeof root.AbortController === 'function' ? new root.AbortController() : null;
        var opts = {
            method: 'GET',
            cache: 'no-store',
            credentials: 'omit',
            referrerPolicy: 'no-referrer',
            headers: { Accept: 'application/json' }
        };
        if (ctrl) opts.signal = ctrl.signal;
        var timer = setTimeout(function () {
            if (ctrl) {
                try { ctrl.abort(); } catch (err) {}
            }
        }, timeoutMs || API_TIMEOUT_MS);
        return Promise.resolve().then(function () {
            return fetchFn(url, opts);
        }).then(function (res) {
            if (!res || !res.ok || typeof res.json !== 'function') throw new Error('status');
            return res.json();
        }).then(function (data) {
            clearTimeout(timer);
            return data;
        }, function (err) {
            clearTimeout(timer);
            throw err;
        });
    }

    function triggerProbe(url) {
        var fetchFn = root.fetch;
        if (typeof fetchFn === 'function') {
            var ctrl = typeof root.AbortController === 'function' ? new root.AbortController() : null;
            var opts = {
                method: 'GET',
                mode: 'no-cors',
                cache: 'no-store',
                credentials: 'omit',
                referrerPolicy: 'no-referrer',
                redirect: 'manual'
            };
            if (ctrl) opts.signal = ctrl.signal;
            var timer = setTimeout(function () {
                if (ctrl) {
                    try { ctrl.abort(); } catch (err) {}
                }
            }, PROBE_TIMEOUT_MS);
            Promise.resolve().then(function () {
                return fetchFn(url, opts);
            }).then(function () {
                clearTimeout(timer);
            }, function () {
                clearTimeout(timer);
            });
            return;
        }
        try {
            if (typeof root.Image !== 'function') return;
            var img = new root.Image();
            img.referrerPolicy = 'no-referrer';
            img.src = url;
        } catch (err) {}
    }

    function loadDns(token) {
        probeUrls(token).forEach(triggerProbe);
        return delay(DNS_WAIT_MS).then(function () {
            var url = dnsResultUrl(token);
            if (!url) throw new Error('token');
            return fetchJson(url, API_TIMEOUT_MS);
        });
    }

    var state = { ip: 'pending', dns: 'pending', webrtc: 'pending' };
    var generation = 0;
    var webrtcTimer = 0;
    var CARD_STATES = ['ok', 'issue', 'incomplete', 'unavailable'];

    function setCard(el, status) {
        if (!el || !el.classList) return;
        CARD_STATES.forEach(function (name) { el.classList.remove(name); });
        if (CARD_STATES.indexOf(status) !== -1) el.classList.add(status);
    }

    function readWebrtc(doc) {
        var el = doc.querySelector('#leak-result .leak-verdict');
        if (!el) return 'pending';
        return webrtcStatus(el.getAttribute('data-verdict'));
    }

    function paintSummary(doc, result) {
        var el = doc.getElementById('vpn-summary');
        if (!el) return;
        var summary = result.summary || 'pending';
        el.className = 'vpn-summary ' + summary;
        el.setAttribute('data-summary', summary);
        el.innerHTML = '<p class="vpn-summary-title">' + esc(result.text || PENDING.text) + '</p>' +
            (result.detail ? '<p class="vpn-summary-detail">' + esc(result.detail) + '</p>' : '');
    }

    function applyWebrtcCard(doc) {
        var card = doc.getElementById('vpn-webrtc');
        if (state.webrtc === 'pending') setCard(card, '');
        else if (state.webrtc === 'issue') setCard(card, 'issue');
        else if (state.webrtc === 'ok') setCard(card, 'ok');
        else setCard(card, 'incomplete');
    }

    function publish(doc) {
        var button = doc.getElementById('vpn-again');
        var widget = doc.getElementById('vpn-check');
        if (state.ip === 'pending' || state.dns === 'pending' || state.webrtc === 'pending') {
            paintSummary(doc, PENDING);
            if (widget) widget.setAttribute('aria-busy', 'true');
            return;
        }
        paintSummary(doc, summarize(state));
        if (widget) widget.setAttribute('aria-busy', 'false');
        if (button) button.disabled = false;
    }

    function watchWebrtc(doc) {
        var box = doc.getElementById('leak-result');
        function sync() {
            state.webrtc = readWebrtc(doc);
            applyWebrtcCard(doc);
            publish(doc);
        }
        if (box && typeof root.MutationObserver === 'function') {
            var observer = new root.MutationObserver(sync);
            observer.observe(box, { childList: true, subtree: true, attributes: true, characterData: true });
        }
        sync();
    }

    function rerunWebrtc(doc) {
        state.webrtc = 'pending';
        applyWebrtcCard(doc);
        if (root.ignixWebRtcLeak && typeof root.ignixWebRtcLeak.run === 'function') {
            root.ignixWebRtcLeak.run(doc);
            return;
        }
        var again = doc.getElementById('leak-again');
        if (again && typeof again.click === 'function') again.click();
    }

    function showVpnRejectedQuery(anchor) {
        if (!anchor || !anchor.parentNode || !root.location) return;
        var raw = '';
        try { raw = new URLSearchParams(root.location.search).get('q') || ''; } catch (e) { return; }
        if (!raw) return;
        if (anchor.parentNode.querySelector('.rejected-query')) return;
        var note = anchor.ownerDocument.createElement('div');
        note.className = 'error-card rejected-query';
        note.textContent = 'Could not look up "' + raw + '"';
        anchor.parentNode.insertBefore(note, anchor);
    }

    function start(doc) {
        var gen = ++generation;
        var ipBody = doc.getElementById('vpn-ip-body');
        var dnsBody = doc.getElementById('vpn-dns-body');
        var button = doc.getElementById('vpn-again');
        var widget = doc.getElementById('vpn-check');
        state.ip = 'pending';
        state.dns = 'pending';
        state.webrtc = readWebrtc(doc);
        if (button) button.disabled = true;
        if (widget) widget.setAttribute('aria-busy', 'true');
        showVpnRejectedQuery(widget);
        if (ipBody) ipBody.innerHTML = '<p class="vpn-pending">Checking the address this connection uses…</p>';
        if (dnsBody) dnsBody.innerHTML = '<p class="vpn-pending">Checking which resolvers answered…</p>';
        setCard(doc.getElementById('vpn-ip'), '');
        setCard(doc.getElementById('vpn-dns'), '');
        applyWebrtcCard(doc);
        publish(doc);
        clearTimeout(webrtcTimer);
        webrtcTimer = setTimeout(function () {
            if (gen !== generation) return;
            if (state.webrtc === 'pending') {
                state.webrtc = 'incomplete';
                applyWebrtcCard(doc);
                publish(doc);
            }
        }, WEBRTC_TIMEOUT_MS);
        var ipP = fetchJson(vpnUrl(), API_TIMEOUT_MS).then(assessIp, function () { return ipUnavailable(); });
        var dnsP = loadDns(randomToken()).then(function (payload) { return payload; }, function () { return null; });
        ipP.then(function (ip) {
            if (gen !== generation) return;
            state.ip = ip.status;
            if (ipBody) ipBody.innerHTML = renderIp(ip);
            setCard(doc.getElementById('vpn-ip'), ip.status);
            publish(doc);
        });
        Promise.all([ipP, dnsP]).then(function (pair) {
            if (gen !== generation) return;
            var dns = assessDns(pair[0], pair[1]);
            state.dns = dns.status;
            if (dnsBody) dnsBody.innerHTML = renderDns(dns);
            setCard(doc.getElementById('vpn-dns'), dns.status);
            publish(doc);
        });
    }

    function boot() {
        var doc = root.document;
        if (!doc || !doc.getElementById) return;
        var widget = doc.getElementById('vpn-check');
        if (!widget || widget.getAttribute('data-booted') === '1') return;
        widget.setAttribute('data-booted', '1');
        watchWebrtc(doc);
        var button = doc.getElementById('vpn-again');
        if (button) {
            button.addEventListener('click', function () {
                rerunWebrtc(doc);
                start(doc);
            });
        }
        start(doc);
    }

    var api = {
        UNAVAILABLE: UNAVAILABLE,
        API_ORIGIN: API_ORIGIN,
        SUMMARY: SUMMARY,
        DNS_WAIT_MS: DNS_WAIT_MS,
        assessIp: assessIp,
        assessDns: assessDns,
        webrtcStatus: webrtcStatus,
        summarize: summarize,
        renderSummary: renderSummary,
        renderIp: renderIp,
        renderDns: renderDns,
        lookupHref: lookupHref,
        vpnUrl: vpnUrl,
        probeUrl: probeUrl,
        probeUrls: probeUrls,
        dnsResultUrl: dnsResultUrl,
        randomToken: randomToken,
        sameNetwork: sameNetwork,
        sameOrg: sameOrg,
        publicDnsName: publicDnsName,
        safeIp: safeIp,
        formatAsn: formatAsn
    };

    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) {
        root.ignixVpnCheck = api;
        if (root.document) {
            if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', boot);
            else boot();
        }
    }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
