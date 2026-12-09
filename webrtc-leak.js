/* WebRTC leak test. Runs in the browser. Node can require this file for the comparison. */
(function (root) {
    'use strict';

    var VERDICT = {
        ok: 'No leak',
        leak: 'Possible leak: WebRTC shows a different public IP',
        blocked: 'WebRTC blocked/disabled'
    };

    var STUN = ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'];
    var SITE_IP_URL = 'https://api.ipify.org?format=json';
    var GATHER_MS = 8000;

    function esc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function parseV4(raw) {
        var value = String(raw == null ? '' : raw).trim();
        if (!/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(value)) return null;
        var parts = value.split('.');
        var nums = [];
        for (var i = 0; i < parts.length; i++) {
            if (parts[i].length > 1 && parts[i].charAt(0) === '0') return null;
            var n = Number(parts[i]);
            if (n > 255) return null;
            nums.push(n);
        }
        return nums;
    }

    function v4Kind(parts) {
        var a = parts[0];
        var b = parts[1];
        if (a === 0 || a === 10 || a === 127) return 'local';
        if (a === 169 && b === 254) return 'local';
        if (a === 172 && b >= 16 && b <= 31) return 'local';
        if (a === 192 && b === 168) return 'local';
        if (a >= 224) return '';
        return 'public';
    }

    function expandIPv6(raw) {
        var value = String(raw == null ? '' : raw).trim().toLowerCase();
        var zone = value.indexOf('%');
        if (zone !== -1) value = value.slice(0, zone);
        if (!value || value.indexOf(':::') !== -1) return '';
        if (value.indexOf('.') !== -1) {
            var last = value.lastIndexOf(':');
            if (last === -1) return '';
            var v4 = parseV4(value.slice(last + 1));
            if (!v4) return '';
            var hi = ((v4[0] << 8) | v4[1]).toString(16);
            var lo = ((v4[2] << 8) | v4[3]).toString(16);
            value = value.slice(0, last) + ':' + hi + ':' + lo;
        }
        if (!/^[0-9a-f:]+$/.test(value)) return '';
        var halves = value.split('::');
        if (halves.length > 2) return '';
        var head = halves[0] ? halves[0].split(':') : [];
        var tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
        if (halves.length === 1 && head.length !== 8) return '';
        var missing = 8 - head.length - tail.length;
        if (halves.length === 2 && missing < 1 && !(head.length + tail.length === 8 && missing === 0)) {
            if (missing < 0) return '';
        }
        if (halves.length === 2 && head.length + tail.length > 7) return '';
        var groups = halves.length === 2 ? head.concat(new Array(missing).fill('0'), tail) : head;
        if (groups.length !== 8) return '';
        var out = [];
        for (var i = 0; i < groups.length; i++) {
            if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return '';
            out.push(('0000' + groups[i]).slice(-4));
        }
        return out.join(':');
    }

    function compressIPv6(expanded) {
        var groups = expanded.split(':').map(function (group) {
            return group.replace(/^0+/, '') || '0';
        });
        var bestStart = -1;
        var bestLen = 0;
        var i = 0;
        while (i < groups.length) {
            if (groups[i] !== '0') {
                i += 1;
                continue;
            }
            var j = i;
            while (j < groups.length && groups[j] === '0') j += 1;
            if (j - i > bestLen) {
                bestLen = j - i;
                bestStart = i;
            }
            i = j;
        }
        if (bestLen < 2) return groups.join(':');
        return groups.slice(0, bestStart).join(':') + '::' + groups.slice(bestStart + bestLen).join(':');
    }

    function mappedV4(raw) {
        var expanded = expandIPv6(raw);
        if (!expanded) return null;
        var prefix = '0000:0000:0000:0000:0000:ffff:';
        if (expanded.slice(0, prefix.length) !== prefix) return null;
        var rest = expanded.slice(prefix.length).split(':');
        if (rest.length !== 2) return null;
        var hi = parseInt(rest[0], 16);
        var lo = parseInt(rest[1], 16);
        if (!isFinite(hi) || !isFinite(lo)) return null;
        return [(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255];
    }

    function v6Kind(expanded) {
        if (expanded === '0000:0000:0000:0000:0000:0000:0000:0000') return 'local';
        if (expanded === '0000:0000:0000:0000:0000:0000:0000:0001') return 'local';
        var first = parseInt(expanded.slice(0, 4), 16);
        if (first >= 0xfe80 && first <= 0xfebf) return 'local';
        if (first >= 0xfc00 && first <= 0xfdff) return 'local';
        if (first >= 0xff00) return '';
        return 'public';
    }

    function parseMdns(raw) {
        var value = String(raw == null ? '' : raw).trim().toLowerCase();
        if (value.length < 7 || value.length > 253) return '';
        if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.local$/.test(value)) return '';
        return value;
    }

    function displayAddress(raw) {
        var mapped = mappedV4(raw);
        if (mapped) return mapped.join('.');
        var v4 = parseV4(raw);
        if (v4) return v4.join('.');
        var expanded = expandIPv6(raw);
        if (!expanded) return '';
        return compressIPv6(expanded);
    }

    function canonical(raw) {
        var shown = displayAddress(raw);
        if (!shown) return '';
        if (parseV4(shown)) return '4:' + shown;
        var expanded = expandIPv6(shown);
        if (!expanded) return '';
        return '6:' + expanded;
    }

    function sameAddress(a, b) {
        var left = canonical(a);
        var right = canonical(b);
        return !!left && left === right;
    }

    function classifyAddress(raw) {
        var mdns = parseMdns(raw);
        if (mdns) return { kind: 'mdns', address: mdns };
        var shown = displayAddress(raw);
        if (!shown) return null;
        var v4 = parseV4(shown);
        if (v4) {
            var kind4 = v4Kind(v4);
            if (!kind4) return null;
            return { kind: kind4, address: shown };
        }
        var expanded = expandIPv6(shown);
        if (!expanded) return null;
        var kind6 = v6Kind(expanded);
        if (!kind6) return null;
        return { kind: kind6, address: shown };
    }

    function parseCandidate(input) {
        if (input == null) return null;
        var type = '';
        var address = '';
        var protocol = '';
        var line = '';
        if (typeof input === 'string') line = input.trim();
        else if (typeof input === 'object') {
            line = String(input.candidate || '').trim();
            type = String(input.type || '').toLowerCase();
            address = String(input.address || input.ip || '').trim();
            protocol = String(input.protocol || '').toLowerCase();
        } else return null;
        if (line) {
            var s = line.indexOf('a=') === 0 ? line.slice(2).trim() : line;
            var parts = s.split(/\s+/);
            if (parts[0].indexOf('candidate:') === 0 && parts.length >= 8) {
                protocol = String(parts[2] || '').toLowerCase();
                address = parts[4];
                var typAt = parts.indexOf('typ');
                if (typAt === -1 || !parts[typAt + 1]) return null;
                type = String(parts[typAt + 1]).toLowerCase();
            }
        }
        if (address.charAt(0) === '[' && address.charAt(address.length - 1) === ']') {
            address = address.slice(1, -1);
        }
        if (type !== 'host' && type !== 'srflx' && type !== 'prflx' && type !== 'relay') return null;
        if (type === 'relay') {
            var relayShown = displayAddress(address) || parseMdns(address);
            if (!relayShown) return null;
            return { type: 'relay', kind: 'relay', address: relayShown, protocol: protocol };
        }
        var classified = classifyAddress(address);
        if (!classified) return null;
        return { type: type, kind: classified.kind, address: classified.address, protocol: protocol };
    }

    function dedupe(items) {
        var seen = {};
        var out = [];
        items.forEach(function (item) {
            var key = item.type + '|' + item.kind + '|' + item.address;
            if (seen[key]) return;
            seen[key] = true;
            out.push(item);
        });
        return out;
    }

    function lookupHref(ip) {
        var shown = displayAddress(ip);
        if (!shown) return '';
        return '/?tab=ip&ip=' + encodeURIComponent(shown) + '&full=1';
    }

    function assess(candidates, siteIp) {
        var parsed = [];
        (candidates || []).forEach(function (candidate) {
            var item = candidate && candidate.kind && candidate.address ? candidate : parseCandidate(candidate);
            if (item) parsed.push(item);
        });
        var unique = dedupe(parsed);
        var site = displayAddress(siteIp || '');
        if (!unique.length) {
            return { verdict: 'blocked', text: VERDICT.blocked, siteIp: site, publicIps: [], localIps: [], mdns: [] };
        }
        var usable = unique.filter(function (item) { return item.kind !== 'relay'; });
        var publicIps = usable.filter(function (item) { return item.kind === 'public'; });
        var localIps = usable.filter(function (item) { return item.kind === 'local'; });
        var mdns = usable.filter(function (item) { return item.kind === 'mdns'; });
        if (!usable.length) {
            return { verdict: 'ok', text: VERDICT.ok, siteIp: site, publicIps: [], localIps: [], mdns: [], relayOnly: true };
        }
        if (publicIps.length && !site) {
            return {
                verdict: 'unknown',
                text: 'This page could not read the address it sees, so it cannot say whether WebRTC leaked.',
                siteIp: '',
                publicIps: publicIps,
                localIps: localIps,
                mdns: mdns
            };
        }
        var different = site ? publicIps.filter(function (item) { return !sameAddress(item.address, site); }) : [];
        if (different.length) {
            return { verdict: 'leak', text: VERDICT.leak, siteIp: site, publicIps: publicIps, localIps: localIps, mdns: mdns };
        }
        return { verdict: 'ok', text: VERDICT.ok, siteIp: site, publicIps: publicIps, localIps: localIps, mdns: mdns };
    }

    function typeLabel(type) {
        if (type === 'srflx') return 'server reflexive';
        if (type === 'prflx') return 'peer reflexive';
        if (type === 'host') return 'host';
        return type || '';
    }

    function rows(items, link) {
        return items.map(function (item) {
            var label = typeLabel(item.type) + (item.protocol ? ' · ' + item.protocol : '');
            var addr = esc(item.address);
            var action = '';
            if (link) {
                var href = lookupHref(item.address);
                if (href) action = '<a href="' + esc(href) + '">Look up</a>';
            }
            return '<li class="leak-row"><span class="leak-addr">' + addr + '</span><span class="leak-type">' + esc(label) + '</span>' + action + '</li>';
        }).join('');
    }

    function section(title, items, link, note) {
        if (!items.length) return '';
        return '<h3>' + esc(title) + '</h3><ul class="leak-list">' + rows(items, link) + '</ul>' + (note || '');
    }

    function summary(result) {
        if (result.verdict === 'leak') return 'WebRTC revealed a public address that is not the one this site sees.';
        if (result.verdict === 'blocked') return 'This browser produced no ICE candidates.';
        if (result.verdict === 'unknown') return 'Public addresses are listed below. Without the address this site sees, they cannot be compared.';
        if (result.relayOnly) return 'WebRTC ran and did not reveal a public or local address.';
        if (!result.publicIps.length) return 'WebRTC did not reveal a public address. Local addresses and .local names are not a leak.';
        return 'Every public address from WebRTC matches the address this site sees.';
    }

    function renderResult(result) {
        var cls = result.verdict === 'leak' ? 'leak' : (result.verdict === 'ok' ? 'ok' : 'blocked');
        var html = '<p class="leak-verdict ' + cls + '" data-verdict="' + esc(result.verdict) + '">' + esc(result.text) + '</p>';
        html += '<p class="leak-summary">' + esc(summary(result)) + '</p>';
        if (result.siteIp) {
            var siteHref = lookupHref(result.siteIp);
            html += '<p class="leak-site">Address this site sees: <span class="leak-addr">' + esc(result.siteIp) + '</span> <a href="' + esc(siteHref) + '">Look up</a></p>';
        } else if (result.verdict !== 'blocked') {
            html += '<p class="leak-site">Address this site sees: unavailable</p>';
        }
        html += section('Public addresses from WebRTC', result.publicIps, true, '');
        html += section('Local addresses', result.localIps, false, '<p class="leak-note">A private or link-local address is on your own network. It is not the public IP this comparison uses.</p>');
        html += section('mDNS names', result.mdns, false, '<p class="leak-note">A name ending in .local is an mDNS placeholder. It is not a public IP, and it is not a leak.</p>');
        return html;
    }

    function detectSiteIp() {
        return fetch(SITE_IP_URL)
            .then(function (response) { return response.json(); })
            .then(function (data) {
                var ip = data && data.ip ? String(data.ip).trim() : '';
                return displayAddress(ip);
            })
            .catch(function () { return ''; });
    }

    function gatherCandidates() {
        return new Promise(function (resolve) {
            var RTC = root.RTCPeerConnection;
            if (typeof RTC !== 'function') {
                resolve([]);
                return;
            }
            var pc;
            try {
                pc = new RTC({ iceServers: STUN.map(function (url) { return { urls: url }; }) });
            } catch (err) {
                resolve([]);
                return;
            }
            var found = [];
            var finished = false;
            var timer = setTimeout(finish, GATHER_MS);
            function finish() {
                if (finished) return;
                finished = true;
                clearTimeout(timer);
                var sdp = pc.localDescription && pc.localDescription.sdp;
                if (sdp) {
                    String(sdp).split(/\r?\n/).forEach(function (line) {
                        if (line.indexOf('a=candidate:') === 0 || line.indexOf('candidate:') === 0) found.push(line);
                    });
                }
                try { pc.close(); } catch (closeErr) {}
                resolve(found);
            }
            pc.onicecandidate = function (event) {
                if (!event || !event.candidate) {
                    setTimeout(finish, 0);
                    return;
                }
                found.push(event.candidate);
            };
            pc.onicegatheringstatechange = function () {
                if (pc.iceGatheringState === 'complete') setTimeout(finish, 0);
            };
            try {
                pc.createDataChannel('ignixip');
                pc.createOffer().then(function (offer) {
                    return pc.setLocalDescription(offer);
                }).catch(function () { finish(); });
            } catch (err) {
                finish();
            }
        });
    }

    function showRejectedQuery(anchor) {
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

    function run(doc) {
        var documentRef = doc || root.document;
        var box = documentRef.getElementById('leak-result');
        var button = documentRef.getElementById('leak-again');
        var widget = documentRef.getElementById('webrtc-leak');
        if (!box) return Promise.resolve();
        if (button) button.disabled = true;
        if (widget) widget.setAttribute('aria-busy', 'true');
        box.innerHTML = '<p class="leak-pending">Checking this browser…</p>';
        return Promise.all([gatherCandidates(), detectSiteIp()]).then(function (pair) {
            box.innerHTML = renderResult(assess(pair[0], pair[1]));
        }).catch(function () {
            box.innerHTML = renderResult(assess([], ''));
        }).then(function () {
            if (button) button.disabled = false;
            if (widget) widget.setAttribute('aria-busy', 'false');
        });
    }

    function boot() {
        var documentRef = root.document;
        if (!documentRef || !documentRef.getElementById) return;
        var widget = documentRef.getElementById('webrtc-leak');
        if (!widget || widget.getAttribute('data-booted') === '1') return;
        widget.setAttribute('data-booted', '1');
        var button = documentRef.getElementById('leak-again');
        if (button) button.addEventListener('click', function () { run(documentRef); });
        if (!(widget.closest && widget.closest('#vpn-check'))) showRejectedQuery(widget);
        run(documentRef);
    }

    var api = {
        VERDICT: VERDICT,
        STUN: STUN,
        SITE_IP_URL: SITE_IP_URL,
        parseCandidate: parseCandidate,
        assess: assess,
        lookupHref: lookupHref,
        sameAddress: sameAddress,
        displayAddress: displayAddress,
        renderResult: renderResult,
        classifyAddress: classifyAddress,
        run: run
    };

    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) {
        root.ignixWebRtcLeak = api;
        if (root.document) {
            if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', boot);
            else boot();
        }
    }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
