/* Shared DMARC aggregate-report parser.
   Used by /dmarc.html and /tools/dmarc-report-viewer/.
   The file is read with FileReader and parsed here. It is not uploaded.
   Source IPs found in the report are looked up afterwards. The file is never put in the URL.
*/
// Reports stay in the page. A query string or hash would publish the file, so drop it.
// Capture ?q= first so a crafted link is shown as text and never parsed as HTML.
var ignixRejectedQuery = '';
try { ignixRejectedQuery = new URLSearchParams(location.search).get('q') || ''; } catch (e) {}
if (location.search || (location.hash && location.hash.length > 1)) history.replaceState({}, '', location.pathname);
// ── Known mail providers dictionary ─────────────────────────────────────────
// Maps WHOIS org / netname fragments (lowercased) to friendly labels.
// Order matters — more specific matches should come first.
var PROVIDER_DICT = [
    { match: ['google', 'gmail'], label: 'Google / Gmail' },
    { match: ['microsoft', 'outlook', 'office 365', 'onmicrosoft'], label: 'Microsoft 365 / Outlook' },
    { match: ['appriver'], label: 'AppRiver' },
    { match: ['proofpoint'], label: 'Proofpoint' },
    { match: ['mimecast'], label: 'Mimecast' },
    { match: ['barracuda'], label: 'Barracuda' },
    { match: ['mailchannels'], label: 'MailChannels' },
    { match: ['sendgrid', 'twilio'], label: 'SendGrid' },
    { match: ['mailgun'], label: 'Mailgun' },
    { match: ['amazon ses', 'amazonses'], label: 'Amazon SES' },
    { match: ['postmark'], label: 'Postmark' },
    { match: ['sparkpost'], label: 'SparkPost' },
    { match: ['fastmail'], label: 'Fastmail' },
    { match: ['protonmail', 'proton ag'], label: 'Proton Mail' },
    { match: ['zoho'], label: 'Zoho Mail' },
    { match: ['yahoo'], label: 'Yahoo' },
    { match: ['apple', 'icloud'], label: 'Apple iCloud' },
    { match: ['cloudflare'], label: 'Cloudflare' },
    { match: ['mailerlite'], label: 'MailerLite' },
    { match: ['constant contact'], label: 'Constant Contact' },
    { match: ['mailjet'], label: 'Mailjet' },
    { match: ['hubspot'], label: 'HubSpot' },
    { match: ['activecampaign'], label: 'ActiveCampaign' },
    { match: ['klaviyo'], label: 'Klaviyo' },
    { match: ['intuit'], label: 'Intuit / QuickBooks' },
    { match: ['salesforce'], label: 'Salesforce' },
    { match: ['zendesk'], label: 'Zendesk' },
    { match: ['docusign'], label: 'DocuSign' },
    { match: ['godaddy'], label: 'GoDaddy' },
    { match: ['ovh'], label: 'OVH' },
    { match: ['hetzner'], label: 'Hetzner' },
    { match: ['digitalocean'], label: 'DigitalOcean' },
    { match: ['linode', 'akamai'], label: 'Linode / Akamai' },
    { match: ['ionos'], label: 'IONOS / 1&1' },
    { match: ['aws', 'amazon.com'], label: 'Amazon AWS' },
    { match: ['sky', 'bskyb'], label: 'Sky' },
    { match: ['bt.com', 'british telecom'], label: 'BT' },
    { match: ['virgin media'], label: 'Virgin Media' }
];

function friendlyProvider(orgText) {
    if (!orgText) return null;
    var lower = orgText.toLowerCase();
    for (var i = 0; i < PROVIDER_DICT.length; i++) {
        var entry = PROVIDER_DICT[i];
        for (var j = 0; j < entry.match.length; j++) {
            if (lower.indexOf(entry.match[j]) !== -1) return entry.label;
        }
    }
    return null;
}

// ── State ──────────────────────────────────────────────────────────────────
var loadedReports = []; // [{filename, xml, parsed, error}]
var enrichmentCache = {}; // ip -> {label, org}

// ── DOM refs ───────────────────────────────────────────────────────────────
var dropZone = document.getElementById('drop-zone');
var fileInput = document.getElementById('file-input');
var fileList = document.getElementById('file-list');
var output = document.getElementById('analysis-output');

// ── File handling ──────────────────────────────────────────────────────────
// Files are read with FileReader and parsed in this page. The bytes are not
// uploaded, and they are never copied into the URL.
if (dropZone && fileInput) {
    dropZone.addEventListener('click', function() { fileInput.click(); });
    dropZone.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            fileInput.click();
        }
    });
    dropZone.addEventListener('dragover', function(e) { e.preventDefault(); dropZone.classList.add('dragover'); });
    dropZone.addEventListener('dragleave', function() { dropZone.classList.remove('dragover'); });
    dropZone.addEventListener('drop', function(e) {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        handleFiles(e.dataTransfer.files);
    });
    fileInput.addEventListener('change', function(e) { handleFiles(e.target.files); });
}

var pakoPromise = null;

function ensurePako() {
    if (window.pako) return Promise.resolve();
    if (pakoPromise) return pakoPromise;
    pakoPromise = new Promise(function(resolve, reject) {
        var script = document.createElement('script');
        script.src = 'https://cdnjs.cloudflare.com/ajax/libs/pako/2.1.0/pako.min.js';
        script.onload = function() {
            if (window.pako) resolve();
            else reject(new Error('Could not decompress that file in the browser.'));
        };
        script.onerror = function() {
            reject(new Error('Could not load decompression. A plain XML file does not need it.'));
        };
        document.head.appendChild(script);
    });
    return pakoPromise;
}

function u16(bytes, offset) {
    return bytes[offset] | (bytes[offset + 1] << 8);
}

function u32(bytes, offset) {
    return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function isGzip(bytes) {
    return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

function isZip(bytes) {
    return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b &&
        (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07);
}

function findZipSig(bytes, start) {
    for (var i = start; i + 3 < bytes.length; i++) {
        if (bytes[i] !== 0x50 || bytes[i + 1] !== 0x4b) continue;
        var a = bytes[i + 2];
        var b = bytes[i + 3];
        if ((a === 0x03 && b === 0x04) || (a === 0x01 && b === 0x02) ||
            (a === 0x05 && b === 0x06) || (a === 0x07 && b === 0x08)) return i;
    }
    return bytes.length;
}

function decodeText(bytes) {
    var text = new TextDecoder('utf-8').decode(bytes);
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return text;
}

function looksLikeReport(text) {
    return /<feedback[\s>]/i.test(text || '');
}

function gunzipBytes(bytes) {
    var out = window.pako.ungzip(bytes);
    return out instanceof Uint8Array ? out : new Uint8Array(out);
}

function inflateZip(bytes) {
    var found = [];
    var offset = 0;
    var guard = 0;
    while (offset + 30 <= bytes.length && guard < 2000) {
        guard++;
        if (u32(bytes, offset) !== 0x04034b50) break;
        var flags = u16(bytes, offset + 6);
        var method = u16(bytes, offset + 8);
        var compSize = u32(bytes, offset + 18);
        var nameLen = u16(bytes, offset + 26);
        var extraLen = u16(bytes, offset + 28);
        var nameStart = offset + 30;
        if (nameStart + nameLen + extraLen > bytes.length) throw new Error('That ZIP is truncated.');
        var name = decodeText(bytes.subarray(nameStart, nameStart + nameLen));
        var dataStart = nameStart + nameLen + extraLen;
        var dataEnd;
        var next;
        if ((flags & 8) && !compSize) {
            dataEnd = findZipSig(bytes, dataStart);
            next = dataEnd;
            if (next + 4 <= bytes.length && u32(bytes, next) === 0x08074b50) next += 16;
        } else {
            dataEnd = dataStart + compSize;
            if (dataEnd > bytes.length) throw new Error('That ZIP is truncated.');
            next = dataEnd;
            if (flags & 8) {
                if (next + 4 <= bytes.length && u32(bytes, next) === 0x08074b50) next += 16;
                else next += 12;
            }
        }
        var skip = /\/$/.test(name) || name.indexOf('__MACOSX') !== -1 || /(^|\/)\.DS_Store$/.test(name);
        if (!skip) {
            var payload = bytes.subarray(dataStart, dataEnd);
            var text = '';
            try {
                if (method === 0) {
                    text = isGzip(payload) ? decodeText(gunzipBytes(payload)) : decodeText(payload);
                } else if (method === 8) {
                    text = window.pako.inflateRaw(payload, { to: 'string' });
                }
            } catch (ex) {
                text = '';
            }
            if (looksLikeReport(text)) found.push(text);
        }
        if (next <= offset) break;
        offset = next;
    }
    if (!found.length) throw new Error('No DMARC aggregate report was found in that ZIP. Extract the XML and drop that file.');
    return found;
}

function xmlFromBytes(bytes) {
    if (isGzip(bytes)) {
        var inflated = gunzipBytes(bytes);
        if (isZip(inflated)) return inflateZip(inflated);
        var gzText = decodeText(inflated);
        if (!looksLikeReport(gzText)) throw new Error('That gzip file is not a DMARC aggregate report.');
        return [gzText];
    }
    if (isZip(bytes)) return inflateZip(bytes);
    var plain = decodeText(bytes);
    if (!looksLikeReport(plain)) throw new Error('That file is not a DMARC aggregate report (no feedback element).');
    return [plain];
}

function recordsFromFile(file, bytes) {
    var texts;
    try {
        texts = xmlFromBytes(bytes);
    } catch (ex) {
        return [{ filename: file.name, xml: '', parsed: null, error: ex.message || 'Could not read file' }];
    }
    return texts.map(function(xml, idx) {
        var label = texts.length > 1 ? (file.name + ' (' + (idx + 1) + ')') : file.name;
        var parsed = null;
        var error = null;
        try { parsed = parseReportXML(xml); }
        catch (ex) { error = 'XML parse failed: ' + ex.message; }
        return { filename: label, xml: xml, parsed: parsed, error: error };
    });
}

function handleFiles(fileObjs) {
    var files = Array.prototype.slice.call(fileObjs || []);
    if (files.length === 0) return;
    if (fileInput) fileInput.value = '';
    Promise.all(files.map(readFile)).then(function(groups) {
        groups.forEach(function(list) {
            list.forEach(function(row) { loadedReports.push(row); });
        });
        renderFileList();
        analyse();
    });
}

function readFile(file) {
    return new Promise(function(resolve) {
        var reader = new FileReader();
        reader.onload = function(e) {
            var bytes = new Uint8Array(e.target.result || new ArrayBuffer(0));
            var ready = (isGzip(bytes) || isZip(bytes)) ? ensurePako() : Promise.resolve();
            ready.then(function() {
                resolve(recordsFromFile(file, bytes));
            }).catch(function(ex) {
                resolve([{ filename: file.name, xml: '', parsed: null, error: ex.message || 'Could not read file' }]);
            });
        };
        reader.onerror = function() {
            resolve([{ filename: file.name, xml: '', parsed: null, error: 'File read error' }]);
        };
        reader.readAsArrayBuffer(file);
    });
}

function renderFileList() {
    fileList.innerHTML = loadedReports.map(function(r, i) {
        var statusCls = r.error ? 'err' : 'ok';
        var statusText = r.error ? r.error : (r.parsed ? ('OK, ' + r.parsed.records.length + ' records') : 'pending');
        return '<div class="file-row"><span class="file-name">' + escapeHTML(r.filename) + '</span><span class="file-status ' + statusCls + '">' + escapeHTML(statusText) + ' <a onclick="removeReport(' + i + ')" style="cursor:pointer;margin-left:8px;color:var(--text-dim);">[remove]</a></span></div>';
    }).join('');
}

window.removeReport = function(i) {
    loadedReports.splice(i, 1);
    renderFileList();
    analyse();
};

// ── XML parsing ────────────────────────────────────────────────────────────
function parseReportXML(xmlText) {
    var doc = new DOMParser().parseFromString(xmlText, 'application/xml');
    var parseError = doc.querySelector('parsererror');
    if (parseError) throw new Error('Invalid XML');
    var feedback = doc.querySelector('feedback');
    if (!feedback) throw new Error('Not a DMARC report (no <feedback> root)');

    function text(parent, sel) {
        var el = parent.querySelector(sel);
        return el ? (el.textContent || '').trim() : '';
    }

    var meta = feedback.querySelector('report_metadata');
    var policy = feedback.querySelector('policy_published');
    var report = {
        org: meta ? text(meta, 'org_name') : '',
        email: meta ? text(meta, 'email') : '',
        reportId: meta ? text(meta, 'report_id') : '',
        begin: meta ? parseInt(text(meta, 'date_range > begin')) : 0,
        end: meta ? parseInt(text(meta, 'date_range > end')) : 0,
        policy: policy ? {
            domain: text(policy, 'domain'),
            adkim: text(policy, 'adkim'),
            aspf: text(policy, 'aspf'),
            p: text(policy, 'p'),
            sp: text(policy, 'sp'),
            pct: text(policy, 'pct')
        } : {},
        records: []
    };

    var recs = feedback.querySelectorAll('record');
    for (var i = 0; i < recs.length; i++) {
        var rec = recs[i];
        var row = rec.querySelector('row');
        var pe = row ? row.querySelector('policy_evaluated') : null;
        var ids = rec.querySelector('identifiers');
        var auth = rec.querySelector('auth_results');
        var dkimAuths = auth ? auth.querySelectorAll('dkim') : [];
        var spfAuths = auth ? auth.querySelectorAll('spf') : [];
        var reasons = pe ? pe.querySelectorAll('reason') : [];

        var dkimResults = [];
        for (var j = 0; j < dkimAuths.length; j++) {
            dkimResults.push({
                domain: text(dkimAuths[j], 'domain'),
                result: text(dkimAuths[j], 'r') || text(dkimAuths[j], 'result'),
                selector: text(dkimAuths[j], 'selector')
            });
        }
        var spfResults = [];
        for (var k = 0; k < spfAuths.length; k++) {
            spfResults.push({
                domain: text(spfAuths[k], 'domain'),
                result: text(spfAuths[k], 'r') || text(spfAuths[k], 'result')
            });
        }
        var reasonList = [];
        for (var m = 0; m < reasons.length; m++) {
            reasonList.push({
                type: text(reasons[m], 'type'),
                comment: text(reasons[m], 'comment')
            });
        }

        report.records.push({
            sourceIP: row ? text(row, 'source_ip') : '',
            count: row ? parseInt(text(row, 'count')) || 0 : 0,
            disposition: pe ? text(pe, 'disposition') : '',
            dkimEval: pe ? text(pe, 'dkim') : '',
            spfEval: pe ? text(pe, 'spf') : '',
            headerFrom: ids ? text(ids, 'header_from') : '',
            envelopeFrom: ids ? text(ids, 'envelope_from') : '',
            envelopeTo: ids ? text(ids, 'envelope_to') : '',
            dkim: dkimResults,
            spf: spfResults,
            reasons: reasonList
        });
    }
    return report;
}

// ── Enrichment ─────────────────────────────────────────────────────────────
function enrichIP(ip) {
    if (enrichmentCache[ip]) return Promise.resolve(enrichmentCache[ip]);
    return fetch('https://tools.ignixip.com/whois/' + encodeURIComponent(ip))
        .then(function(r) { return r.ok ? r.json() : null; })
        .then(function(d) {
            var org = '';
            if (d && d.rdap && d.rdap.name) org = d.rdap.name;
            if (d && d.rdap && d.rdap.entities) {
                for (var i = 0; i < d.rdap.entities.length; i++) {
                    var e = d.rdap.entities[i];
                    if (e.vcardArray && e.vcardArray[1]) {
                        for (var j = 0; j < e.vcardArray[1].length; j++) {
                            if (e.vcardArray[1][j][0] === 'fn' && e.vcardArray[1][j][3]) {
                                if (!org || org.indexOf('-') === 0) org = e.vcardArray[1][j][3];
                                break;
                            }
                        }
                    }
                }
            }
            var friendly = friendlyProvider(org);
            var result = { label: friendly || org || 'Unknown', org: org };
            enrichmentCache[ip] = result;
            return result;
        })
        .catch(function() {
            var result = { label: 'Unknown', org: '' };
            enrichmentCache[ip] = result;
            return result;
        });
}

// ── Analysis ───────────────────────────────────────────────────────────────
function analyse() {
    var good = loadedReports.filter(function(r) { return r.parsed && !r.error; });
    if (good.length === 0) {
        output.innerHTML = '';
        return;
    }
    output.innerHTML = '<div class="loading">Looking up sender IPs...</div>';

    // Aggregate by source IP across all reports
    var bySender = {};
    var allIPs = {};
    good.forEach(function(r) {
        r.parsed.records.forEach(function(rec) {
            if (!rec.sourceIP) return;
            allIPs[rec.sourceIP] = true;
            if (!bySender[rec.sourceIP]) {
                bySender[rec.sourceIP] = {
                    ip: rec.sourceIP,
                    count: 0,
                    passDMARC: 0,
                    failDMARC: 0,
                    passDKIM: 0,
                    failDKIM: 0,
                    passSPF: 0,
                    failSPF: 0,
                    reportsSeen: {},
                    records: []
                };
            }
            var s = bySender[rec.sourceIP];
            s.count += rec.count;
            var dkimOK = rec.dkimEval === 'pass';
            var spfOK = rec.spfEval === 'pass';
            var dmarcOK = dkimOK || spfOK; // DMARC passes if EITHER passes with alignment
            if (dmarcOK) s.passDMARC += rec.count; else s.failDMARC += rec.count;
            if (dkimOK) s.passDKIM += rec.count; else s.failDKIM += rec.count;
            if (spfOK) s.passSPF += rec.count; else s.failSPF += rec.count;
            s.reportsSeen[r.filename] = (s.reportsSeen[r.filename] || 0) + rec.count;
            s.records.push({ report: r.filename, rec: rec });
        });
    });

    // Enrich all IPs in parallel
    var ips = Object.keys(allIPs);
    var enrichPromises = ips.map(function(ip) { return enrichIP(ip); });
    Promise.all(enrichPromises).then(function() {
        render(good, bySender);
    });
}

// ── Rendering ──────────────────────────────────────────────────────────────
function render(reports, bySender) {
    var totalMessages = 0, totalPass = 0;
    var policyDomain = reports[0].parsed.policy.domain || '';
    var policyP = reports[0].parsed.policy.p || '';
    var senders = Object.values(bySender).sort(function(a, b) { return b.count - a.count; });
    senders.forEach(function(s) { totalMessages += s.count; totalPass += s.passDMARC; });
    var passRate = totalMessages > 0 ? Math.round(100 * totalPass / totalMessages) : 0;

    var dates = reports.map(function(r) { return [r.parsed.begin, r.parsed.end]; }).flat();
    var earliest = Math.min.apply(null, dates);
    var latest = Math.max.apply(null, dates);

    var html = '';

    // At a glance
    html += '<div class="section"><div class="section-title">At a glance</div>';
    html += '<div class="at-glance">';
    html += glanceCard('Domain', policyDomain || '—', 'blue');
    html += glanceCard('Policy', policyP || '—', policyP === 'reject' ? 'green' : (policyP === 'quarantine' ? 'amber' : ''));
    html += glanceCard('Reports', reports.length);
    html += glanceCard('Messages', totalMessages.toLocaleString());
    html += glanceCard('Senders', senders.length);
    html += glanceCard('Pass rate', passRate + '%', passRate >= 95 ? 'green' : (passRate >= 80 ? 'amber' : 'red'));
    html += glanceCard('Period', formatDateRange(earliest, latest), '');
    html += '</div></div>';

    // Summary in prose
    html += '<div class="section"><div class="section-title">Summary</div>';
    html += '<div class="summary-text">' + writeSummary(reports, senders, totalMessages, totalPass, passRate, policyP) + '</div></div>';
    if (window.ignixWatch && policyDomain) html += window.ignixWatch.cta(policyDomain);

    // Findings
    var findings = generateFindings(senders, totalMessages, policyP, reports);
    if (findings.length > 0) {
        html += '<div class="section"><div class="section-title">Findings</div>';
        html += '<div class="findings">';
        findings.forEach(function(f) {
            html += '<div class="finding ' + f.level + '"><strong>' + escapeHTML(f.title) + '</strong> &mdash; ' + f.detail + '</div>';
        });
        html += '</div></div>';
    }

    // Tabs
    html += '<div class="section">';
    html += '<div class="tabs">';
    html += '<button class="tab-btn active" onclick="switchTab(\'sender\')">By sender</button>';
    html += '<button class="tab-btn" onclick="switchTab(\'report\')">By report</button>';
    html += '</div>';

    // Sender tab
    html += '<div class="tab-pane active" id="tab-sender">';
    senders.forEach(function(s, idx) {
        var enriched = enrichmentCache[s.ip] || { label: 'Unknown', org: '' };
        var dmarcBadge;
        if (s.failDMARC === 0) dmarcBadge = '<span class="badge pass">DMARC pass</span>';
        else if (s.passDMARC === 0) dmarcBadge = '<span class="badge fail">DMARC fail</span>';
        else dmarcBadge = '<span class="badge mixed">Mixed</span>';
        var spfBadge = s.failSPF === 0 ? '<span class="badge pass">SPF</span>' : (s.passSPF === 0 ? '<span class="badge fail">SPF</span>' : '<span class="badge mixed">SPF</span>');
        var dkimBadge = s.failDKIM === 0 ? '<span class="badge pass">DKIM</span>' : (s.passDKIM === 0 ? '<span class="badge fail">DKIM</span>' : '<span class="badge mixed">DKIM</span>');
        var numReports = Object.keys(s.reportsSeen).length;
        html += '<div class="sender-row">';
        html += '<div class="sender-head">';
        html += '<div><span class="sender-label">' + escapeHTML(enriched.label) + '</span><span class="sender-ip">' + escapeHTML(s.ip) + '</span></div>';
        html += '<div class="sender-badges">' + dmarcBadge + spfBadge + dkimBadge + '</div>';
        html += '</div>';
        html += '<div class="sender-meta">';
        html += '<span><strong>' + s.count.toLocaleString() + '</strong> message' + (s.count === 1 ? '' : 's') + '</span>';
        html += '<span>Pass: <strong>' + s.passDMARC + '</strong> &middot; Fail: <strong>' + s.failDMARC + '</strong></span>';
        html += '<span>Seen in <strong>' + numReports + '</strong> report' + (numReports === 1 ? '' : 's') + '</span>';
        if (enriched.org && enriched.org !== enriched.label) html += '<span class="muted">' + escapeHTML(enriched.org) + '</span>';
        html += '</div>';
        html += '<a class="sender-toggle" onclick="toggleSender(' + idx + ')">Show detail</a>';
        html += '<div class="sender-detail" id="sender-detail-' + idx + '">';
        html += '<table><thead><tr><th>Report</th><th>Count</th><th>DMARC</th><th>DKIM</th><th>SPF</th><th>Notes</th></tr></thead><tbody>';
        s.records.forEach(function(entry) {
            var notes = [];
            if (entry.rec.reasons && entry.rec.reasons.length > 0) {
                entry.rec.reasons.forEach(function(r) {
                    notes.push(r.type + (r.comment ? ': ' + r.comment : ''));
                });
            }
            if (entry.rec.envelopeFrom && entry.rec.envelopeFrom !== entry.rec.headerFrom) notes.push('env-from: ' + entry.rec.envelopeFrom);
            html += '<tr><td class="muted">' + escapeHTML(entry.report) + '</td><td>' + escapeHTML(entry.rec.count) + '</td><td>' + escapeHTML(entry.rec.dkimEval) + '/' + escapeHTML(entry.rec.spfEval) + '</td><td>' + (entry.rec.dkim.map(function(d) { return escapeHTML(d.domain) + '=' + escapeHTML(d.result); }).join('<br>') || '—') + '</td><td>' + (entry.rec.spf.map(function(d) { return escapeHTML(d.domain) + '=' + escapeHTML(d.result); }).join('<br>') || '—') + '</td><td>' + escapeHTML(notes.join('; ')) + '</td></tr>';
        });
        html += '</tbody></table>';
        html += '</div>';
        html += '</div>';
    });
    html += '</div>';

    // Report tab
    html += '<div class="tab-pane" id="tab-report">';
    reports.forEach(function(r) {
        var total = r.parsed.records.reduce(function(acc, rec) { return acc + rec.count; }, 0);
        var pass = r.parsed.records.reduce(function(acc, rec) {
            return acc + ((rec.dkimEval === 'pass' || rec.spfEval === 'pass') ? rec.count : 0);
        }, 0);
        html += '<div class="report-block">';
        html += '<div class="report-head">';
        html += '<div class="report-title">' + escapeHTML(r.parsed.org || 'Unknown reporter') + ' <span class="muted" style="font-weight:400;">&middot; ' + escapeHTML(r.filename) + '</span></div>';
        html += '<div class="report-meta">' + formatDateRange(r.parsed.begin, r.parsed.end) + ' &middot; ' + total + ' msg &middot; ' + pass + ' pass</div>';
        html += '</div>';
        html += '<div class="report-records"><table><thead><tr><th>Source IP</th><th>Sender</th><th>Count</th><th>DMARC</th><th>Notes</th></tr></thead><tbody>';
        r.parsed.records.sort(function(a, b) { return b.count - a.count; }).forEach(function(rec) {
            var label = (enrichmentCache[rec.sourceIP] || {}).label || '—';
            var dmarc = (rec.dkimEval === 'pass' || rec.spfEval === 'pass') ? '<span style="color:var(--green);">pass</span>' : '<span style="color:var(--red);">fail</span>';
            var notes = rec.reasons && rec.reasons.length > 0 ? rec.reasons.map(function(r) { return r.type; }).join(', ') : '';
            html += '<tr><td>' + escapeHTML(rec.sourceIP) + '</td><td>' + escapeHTML(label) + '</td><td>' + rec.count + '</td><td>' + dmarc + '</td><td class="muted">' + escapeHTML(notes) + '</td></tr>';
        });
        html += '</tbody></table></div>';
        html += '</div>';
    });
    html += '</div>';

    html += '</div>'; // end section

    output.innerHTML = html;
}

function glanceCard(label, value, cls) {
    return '<div class="glance-card"><div class="glance-label">' + label + '</div><div class="glance-value ' + (cls || '') + '">' + value + '</div></div>';
}

// ── Summary + findings ────────────────────────────────────────────────────
function writeSummary(reports, senders, totalMessages, totalPass, passRate, policy) {
    if (senders.length === 0) return 'No records to analyse.';
    var authSenders = senders.filter(function(s) { return s.failDMARC === 0; });
    var failingSenders = senders.filter(function(s) { return s.passDMARC === 0 && s.count > 0; });
    var mixedSenders = senders.filter(function(s) { return s.passDMARC > 0 && s.failDMARC > 0; });

    var parts = [];
    parts.push('<strong>' + totalMessages.toLocaleString() + '</strong> message' + (totalMessages === 1 ? '' : 's') + ' across ' + reports.length + ' report' + (reports.length === 1 ? '' : 's') + ' from <strong>' + senders.length + '</strong> unique sender' + (senders.length === 1 ? '' : 's') + '.');

    // Note when overall pass rate is dominated by a single outlier
    if (failingSenders.length > 0) {
        var topFailing = failingSenders.sort(function(a, b) { return b.count - a.count; })[0];
        var topFailingLabel = (enrichmentCache[topFailing.ip] || {}).label || topFailing.ip;
        if (topFailing.count > totalMessages * 0.5) {
            parts.push('The overall pass rate of <strong>' + passRate + '%</strong> is skewed by one large unauthenticated sender: <strong>' + escapeHTML(topFailingLabel) + ' (' + escapeHTML(topFailing.ip) + ')</strong> accounts for <strong>' + topFailing.count + '</strong> failing messages. Excluding this sender, the remaining pass rate is <strong>' + Math.round(100 * totalPass / Math.max(1, totalMessages - topFailing.count)) + '%</strong>.');
        } else {
            parts.push('Pass rate is <strong>' + passRate + '%</strong>. The largest unauthenticated sender is <strong>' + escapeHTML(topFailingLabel) + ' (' + escapeHTML(topFailing.ip) + ')</strong> with <strong>' + topFailing.count + '</strong> message' + (topFailing.count === 1 ? '' : 's') + '.');
        }
    } else {
        parts.push('Pass rate is <strong>' + passRate + '%</strong>.');
    }

    parts.push(authSenders.length + ' sender' + (authSenders.length === 1 ? '' : 's') + ' authenticated cleanly; ' + failingSenders.length + ' failed entirely; ' + mixedSenders.length + ' had mixed results.');

    if (policy === 'none') {
        parts.push('Your policy is <strong>p=none</strong> &mdash; reporting-only mode. No messages were blocked.');
    } else if (policy === 'quarantine') {
        parts.push('Your policy is <strong>p=quarantine</strong> &mdash; failing messages would be sent to spam.');
    } else if (policy === 'reject') {
        parts.push('Your policy is <strong>p=reject</strong> &mdash; failing messages would be refused.');
    }
    return parts.join(' ');
}

function generateFindings(senders, totalMessages, policy, reports) {
    var findings = [];

    // High-volume unauthenticated sender
    senders.forEach(function(s) {
        if (s.failDMARC > 0 && s.passDMARC === 0 && s.count >= Math.max(10, totalMessages * 0.05)) {
            var label = (enrichmentCache[s.ip] || {}).label || s.ip;
            findings.push({
                level: 'alert',
                title: 'High-volume unauthenticated sender',
                detail: '<strong>' + escapeHTML(label) + '</strong> (' + escapeHTML(s.ip) + ') sent <strong>' + s.count + '</strong> message' + (s.count === 1 ? '' : 's') + ' that failed DMARC. This is either a legitimate sender you haven\'t added to your SPF/DKIM config, or someone spoofing your domain. Investigate the IP ownership and envelope-from details.'
            });
        }
    });

    // Mixed authentication — same sender, some pass some fail
    senders.forEach(function(s) {
        if (s.passDMARC > 0 && s.failDMARC > 0 && s.count >= 5) {
            var label = (enrichmentCache[s.ip] || {}).label || s.ip;
            findings.push({
                level: 'warn',
                title: 'Mixed authentication from ' + label,
                detail: '<strong>' + s.passDMARC + '</strong> pass, <strong>' + s.failDMARC + '</strong> fail from ' + escapeHTML(s.ip) + '. A legitimate sender is producing inconsistent results &mdash; could be a misconfigured mail path, forwarding breaking DKIM, or SPF drift.'
            });
        }
    });

    // Consistently-failing DKIM key across all records
    var dkimDomainStats = {};
    reports.forEach(function(r) {
        r.parsed.records.forEach(function(rec) {
            rec.dkim.forEach(function(d) {
                if (!dkimDomainStats[d.domain]) dkimDomainStats[d.domain] = { pass: 0, fail: 0, selector: d.selector };
                if (d.result === 'pass') dkimDomainStats[d.domain].pass += rec.count;
                else dkimDomainStats[d.domain].fail += rec.count;
            });
        });
    });
    Object.keys(dkimDomainStats).forEach(function(dom) {
        var s = dkimDomainStats[dom];
        if (s.fail >= 10 && s.pass === 0) {
            findings.push({
                level: 'warn',
                title: 'DKIM key always fails',
                detail: 'DKIM for <code>' + escapeHTML(dom) + '</code> (selector <code>' + escapeHTML(s.selector || '?') + '</code>) failed ' + s.fail + ' times and never passed. Check whether this DKIM record is still needed or is misconfigured.'
            });
        }
    });

    // Policy recommendation
    if (policy === 'none' && senders.length > 0) {
        var allKnownPass = senders.every(function(s) { return s.failDMARC === 0 || s.count < 3; });
        if (allKnownPass) {
            findings.push({
                level: 'ok',
                title: 'Ready to consider tightening policy',
                detail: 'All significant senders are authenticating. You could consider moving from <code>p=none</code> to <code>p=quarantine</code> to start protecting your domain from spoofing. Review the unauthenticated senders first to confirm none are legitimate.'
            });
        } else {
            findings.push({
                level: 'warn',
                title: 'Not yet ready to tighten policy',
                detail: 'You still have unauthenticated senders. Moving to <code>p=quarantine</code> now would send their messages to spam. Identify whether they are legitimate (and fix authentication) or spoofs (no action needed) first.'
            });
        }
    }

    return findings;
}

// ── Helpers ────────────────────────────────────────────────────────────────
function formatDateRange(beginSec, endSec) {
    if (!beginSec || !endSec) return '—';
    var b = new Date(beginSec * 1000);
    var e = new Date(endSec * 1000);
    var sameDay = b.toDateString() === e.toDateString();
    if (sameDay) return b.toLocaleDateString('en-GB');
    return b.toLocaleDateString('en-GB') + ' — ' + e.toLocaleDateString('en-GB');
}

function escapeHTML(s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

window.switchTab = function(which) {
    document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
    document.querySelectorAll('.tab-pane').forEach(function(p) { p.classList.remove('active'); });
    document.querySelector('.tab-btn[onclick*="\'' + which + '\'"]').classList.add('active');
    document.getElementById('tab-' + which).classList.add('active');
};

(function () {
    if (typeof location === 'undefined' || typeof document === 'undefined') return;
    var raw = typeof ignixRejectedQuery === 'string' ? ignixRejectedQuery : '';
    if (!raw) return;
    function mount() {
        var host = document.getElementById('dmarc-report') || document.getElementById('drop-zone');
        if (!host || (host.parentNode && host.parentNode.querySelector('.rejected-query'))) return;
        var note = document.createElement('div');
        note.className = 'error-card rejected-query';
        note.textContent = 'Could not look up "' + raw + '"';
        if (host.id === 'dmarc-report') host.insertBefore(note, host.firstChild);
        else if (host.parentNode) host.parentNode.insertBefore(note, host);
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
    else mount();
})();

window.toggleSender = function(idx) {
    var d = document.getElementById('sender-detail-' + idx);
    if (!d) return;
    d.classList.toggle('open');
    var link = d.previousElementSibling;
    if (link && link.classList.contains('sender-toggle')) {
        link.textContent = d.classList.contains('open') ? 'Hide detail' : 'Show detail';
    }
};
