#!/usr/bin/env python3
"""Build indexable HTML pages for GitHub Pages.

Edit data/ips.tsv or data/asns.tsv, then run:

    python3 scripts/build_pages.py

Weekly refresh of ASN names from RDAP (keeps the previous text if RDAP fails):

    python3 scripts/build_pages.py --refresh

Add a guide:

    1. Add an object to data/guides/manifest.json (slug, title, description, summary, date, tools, related, cta, optional faqs).
    2. Add the article body as data/guides/<slug>.html. Aim for 700–1200 words in the rendered article.
    3. Run this script. It writes guides/<slug>/index.html, guides/index.html, and sitemap.xml.
    4. Commit the data files and the generated HTML. The pages workflow reruns this script.

The live threat maps page is generated from THREAT_MAPS below. It writes
resources/live-threat-maps/index.html and adds that URL to sitemap.xml.
"""

import argparse
import html
import json
import csv
import re
import shutil
import sys
import urllib.request
from datetime import date
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://ignixip.com"
TODAY = date.today().isoformat()

TOOLS = [
    {
        "slug": "ip-lookup",
        "tab": "ip",
        "embed": "ip",
        "title": "IP address lookup",
        "h1": "IP address lookup",
        "description": "Look up any IPv4 or IPv6 address. See the network owner, location, and AbuseIPDB score. Free, no signup.",
        "lead": "Type an IP address to see who announces it, where it is geolocated, and whether AbuseIPDB has recent reports.",
        "placeholder": "8.8.8.8",
        "button": "Look up",
        "body": "An IP lookup answers a practical question: which network is this address on, and does it have a reputation problem? ignixip queries public routing and geolocation data in your browser and shows the organisation, location, and AbuseIPDB confidence.",
        "faqs": [
            ("What does an IP lookup show?", "The network organisation, a city-level location, the hostname when one is published, and an AbuseIPDB confidence score when that service responds."),
            ("Is the location exact?", "No. Geolocation is approximate, usually city or region, and it is often the location of the network operator rather than a person."),
            ("Can I look up my own address?", "Yes. The What is my IP page shows the address this site sees, and you can open it here for the full report."),
        ],
    },
    {
        "slug": "webrtc-leak-test",
        "client": "webrtc",
        "title": "WebRTC leak test",
        "h1": "WebRTC leak test",
        "description": "See whether your browser is exposing a public IPv4 or IPv6 address through WebRTC that differs from the address this site sees. Runs in your browser.",
        "lead": "Check whether WebRTC is showing a public IP that is not the address this site sees. A hostname ending in .local is not a leak.",
        "body": "WebRTC gathers addresses a browser can be reached on. A server-reflexive address is the public IP a STUN server sees. This page compares those public addresses with the IP this site sees. A hostname ending in .local is an mDNS name, not a public address, and it is not a leak.",
        "faqs": [
            ("What counts as a WebRTC leak?", "A public address your browser gathered that is not the address this site sees. Local addresses and .local mDNS names do not count."),
            ("Does this page upload the candidates?", "No. Your browser talks to the STUN servers named on the page and to the same IP detection service as What is my IP. The result stays in the page."),
            ("Why might WebRTC show an address when I am not using a VPN?", "With no VPN, that public address is often the same one this site sees, so the result is no leak. An extra address, including IPv6, is reported as a possible leak because it is a different public IP."),
        ],
    },
    {
        "slug": "vpn-check",
        "client": "vpncheck",
        "title": "VPN check",
        "h1": "VPN check",
        "description": "See how a VPN, proxy, or Tor connection looks from the internet: the public address, DNS resolvers, and whether WebRTC reveals a different IP.",
        "lead": "One summary, then the public address, the DNS resolvers, and the WebRTC leak test.",
        "body": "Use this while a VPN, proxy, or Tor is connected. It shows the address sites see, the resolvers that looked up a name for this browser, and whether WebRTC gathered a different public address. The WebRTC part is the same test as the WebRTC leak test.",
        "faqs": [
            ("What does Looks private mean?", "The public address is a known VPN or a Tor exit, the DNS resolvers match that network or a chosen DNS provider such as Cloudflare, Google, or Quad9, and WebRTC did not reveal a different public IP."),
            ("What is a DNS leak?", "A DNS leak is when the public address is a VPN, datacentre, or Tor exit, but a resolver on a different network, often a home ISP, still answers the lookup. A resolver that matches the VPN, or a chosen provider such as Cloudflare, Google, or Quad9, is not a leak."),
            ("What does this page send, and is it stored?", "The WebRTC test talks to stun.l.google.com, stun.cloudflare.com, and api.ipify.org. The address and DNS checks talk to tools.ignixip.com. The DNS test also asks your resolver to look up a random name under dl.ignixip.com. That name is kept for about 10 minutes and then dropped. This page adds no tracker."),
            ("Why does a card say it is temporarily unavailable?", "The address and DNS checks need tools.ignixip.com. If that service does not answer, that card says so and the other checks still run."),
        ],
    },
    {
        "slug": "blacklist-check",
        "tab": "bl",
        "embed": "blacklist",
        "title": "IP blacklist check",
        "h1": "IP blacklist check",
        "description": "Check an IPv4 address against 8 DNSBLs (Barracuda BRBL, SpamCop, SORBS SPAM, SORBS HTTP, UCEPROTECT L1, UCEPROTECT L2, Abuse.ch SSLBL and NordSpam) plus AbuseIPDB. Spamhaus is not queried.",
        "lead": "See whether an address is listed on the DNS blacklists this page can query, and what AbuseIPDB currently reports.",
        "placeholder": "8.8.8.8",
        "button": "Check",
        "body_html": True,
        "body": "A blacklist check asks DNS-based lists whether they publish the address. This page queries 8 DNSBLs: Barracuda BRBL, SpamCop, SORBS SPAM, SORBS HTTP, UCEPROTECT L1, UCEPROTECT L2, Abuse.ch SSLBL and NordSpam, plus AbuseIPDB. Spamhaus requires a licensed feed and is not checked here, so a clear result is not a Spamhaus clearance. Use <a href=\"https://check.spamhaus.org/\">Spamhaus's free lookup</a>.",
        "faqs": [
            ("Does this include Spamhaus?", "No. Spamhaus does not answer public resolver queries reliably, and ignixip does not use a licensed feed. Those rows are marked not checked on the full lookup. Use the free lookup at https://check.spamhaus.org/."),
            ("What does a listing mean?", "A listing means that list currently publishes the address. It can be a policy listing, a shared address, or a report of spam. Read the list name before treating it as abuse."),
            ("How current is the result?", "The check runs in your browser when you open or submit the form, so it is not a cached snapshot."),
        ],
    },
    {
        "slug": "dns-lookup",
        "tab": "dns",
        "embed": "dns",
        "title": "DNS lookup",
        "h1": "DNS lookup",
        "description": "Look up A, AAAA, MX, NS, and TXT records for any domain. Free DNS tool from ignixip.",
        "lead": "Query public DNS for a domain and read the records that mail and web servers use.",
        "placeholder": "example.com",
        "button": "Look up",
        "body": "DNS lookup shows the addresses, mail servers, name servers, and text records published for a domain. ignixip asks a public resolver from your browser and lists the answers it receives.",
        "faqs": [
            ("Which record types are shown?", "A, AAAA, MX, NS, and TXT. The full DNS tool on the homepage also requests CNAME."),
            ("Can I check a mail domain?", "Yes. MX and TXT records are the ones that matter for mail delivery and for SPF."),
            ("Why might a record be missing?", "The domain may not publish that type, or the resolver may have failed. Try the full DNS tool if an answer looks incomplete."),
        ],
    },
    {
        "slug": "asn-lookup",
        "tab": "asn",
        "embed": "asn",
        "title": "ASN lookup",
        "h1": "ASN lookup",
        "description": "Look up an autonomous system number. See the registered name of the network operator. Free ASN tool.",
        "lead": "Enter an ASN such as AS15169 to see the name published in the registry.",
        "placeholder": "AS15169",
        "button": "Look up",
        "body": "An autonomous system number identifies a network on the public Internet. This page reads the registration name from RDAP. The static ASN pages on ignixip add a short description and a country for the operators we publish.",
        "faqs": [
            ("What is an ASN?", "It is a number assigned to a network operator, such as an ISP, a cloud provider, or a university."),
            ("How do I write one?", "AS15169 and 15169 are the same network. The form accepts either."),
            ("Where do the ASN pages come from?", "A curated list is built into static HTML so search engines can index them. The form still fetches a live RDAP record."),
        ],
    },
    {
        "slug": "dmarc-check",
        "tab": "dns",
        "embed": "dmarc",
        "title": "DMARC and mail DNS check",
        "h1": "DMARC check",
        "description": "Look up the DNS records a domain publishes for mail, including TXT records used by SPF and DMARC. Free.",
        "lead": "Enter a domain to read the TXT and MX records that mail authentication depends on.",
        "placeholder": "example.com",
        "button": "Check DNS",
        "body_html": True,
        "body": "DMARC and SPF are published as DNS TXT records. This page loads the domain's TXT and MX records so you can see whether a policy is present. To read an aggregate report file, use the <a href=\"/tools/dmarc-report-viewer/\">DMARC XML report viewer</a>.",
        "faqs": [
            ("What should I look for?", "A TXT record starting with v=spf1, and a TXT record at _dmarc.example.com starting with v=DMARC1. This quick form shows TXT records on the domain itself."),
            ("Does this parse a DMARC report?", "No. Drop the XML, .xml.gz or .zip file on the DMARC XML report viewer at /tools/dmarc-report-viewer/. This page is the DNS half of the check."),
            ("Why check MX as well?", "MX records name the servers that receive mail. A domain with no MX and no SPF is not set up to send or receive mail in the usual way."),
        ],
    },
    {
        "slug": "dmarc-report-viewer",
        "client": "dmarc-report",
        "title": "DMARC XML report viewer",
        "h1": "DMARC XML report viewer",
        "description": "Read DMARC aggregate reports in your browser. Drop the XML, .xml.gz or .zip file and see which sources passed or failed. The file is never uploaded.",
        "lead": "Drop a raw DMARC aggregate report — XML, .xml.gz or .zip — and read which servers passed SPF, DKIM and DMARC.",
        "body": "Aggregate reports arrive as compressed XML from Google, Microsoft, Yahoo and other receivers. This page reads those files in the browser and lists each source IP, the pass or fail result, and the policy you published.",
        "faqs": [
            ("Which files can I open?", "Plain XML, gzip-compressed .xml.gz, and a .zip that contains the report. You can drop several files at once."),
            ("Is the report uploaded?", "No. The file is read on this page. It is not sent to ignixip and it is not put in the link. Each source IP is looked up afterwards so the page can name the network."),
            ("How is this different from the DMARC check?", "The DMARC check reads the DNS records. This page reads the aggregate report file a mailbox received."),
        ],
    },
    {
        "slug": "header-analyzer",
        "tab": "headers",
        "embed": "headers",
        "title": "Email header analyser",
        "h1": "Email header analyser",
        "description": "Paste email headers and pull out the IPv4 addresses in Received lines. Then open each address in ignixip.",
        "lead": "Paste a header block. The page lists IPv4 addresses it finds so you can look each one up.",
        "placeholder": "Paste Received headers…",
        "button": "Find addresses",
        "textarea": True,
        "body": "Received headers record the path an email took. The useful part for a reputation check is often an IP address in those lines.",
        "note_html": "<p class=\"client-note\">Headers are parsed 100% in your browser. The text you paste is not uploaded, and it is never written into the URL.</p>\n",
        "faqs": [
            ("Are headers uploaded?", "No. The scan runs in the page. Only a later lookup of an address contacts ignixip's data sources."),
            ("Which addresses matter?", "Start with the earliest public address that is not your own mail provider's internal network. The full header tool traces the order."),
            ("What about IPv6?", "This extractor looks for IPv4. Use the full header tool for a longer trace."),
        ],
    },
    {
        "slug": "bulk-check",
        "tab": "bulk",
        "embed": "bulk",
        "title": "Bulk IP check",
        "h1": "Bulk IP check",
        "description": "Preview up to five IPv4 addresses and their network owners. The full bulk tool checks up to 25 after a free email signup.",
        "lead": "Paste addresses. This page previews the first five. The full tool handles up to 25.",
        "placeholder": "8.8.8.8\n1.1.1.1",
        "button": "Preview",
        "textarea": True,
        "body": "Bulk check is for a short list of addresses from a log or a header, not a whole spam feed. The preview asks for the published organisation of up to five addresses. A free account on the full tool raises that to 25.",
        "faqs": [
            ("How many addresses can I check?", "This page previews five. The full bulk tool accepts 25 per request after you confirm an email address."),
            ("Does the preview include blacklists?", "No. It shows the network owner. Open an address for the reputation check."),
            ("Is the list uploaded?", "Each preview address is looked up individually from your browser. Do not paste addresses you are not allowed to check."),
        ],
    },
]

TOOL_TIPS = {
    "ip-lookup": """<h2>What to do with the result</h2>
<div class="leak-copy">
<p>Use an IP lookup when a log line, a firewall hit, or a Received header names an address you do not recognise. The organisation is whoever currently announces that range. It is often a cloud provider, a broadband ISP, or a hosting company, rather than the person who sent the traffic. An organisation of Google or Amazon means the address sits on their network. It does not, by itself, mean that company wrote the message.</p>
<p>Treat the city as a clue, not a street address. Mobile networks, VPNs, and anycast DNS such as 8.8.8.8 or 1.1.1.1 are often placed in the wrong city, sometimes the wrong country. Decide from the organisation and the ASN whether you are looking at a home connection, a datacentre, or a shared VPN exit. The hostname, when one is published, is reverse DNS. A mail server is expected to have a name that points back at the same address. <a href="/guides/reverse-dns-for-email/">Reverse DNS for email</a> is the check, and who is allowed to publish it.</p>
<p>If the address came from a bounce or a spam complaint, open the <a href="/tools/blacklist-check/">blacklist check</a> next. A familiar organisation with a high AbuseIPDB score is still worth reading. The score is recent community reports, not a verdict. Shared hosting and carrier-grade NAT put many customers on one address, so a cluster of reports can belong to a neighbour. For a mail server you operate, confirm this is the address that actually opens the SMTP connection, then read <a href="/guides/why-is-my-ip-blacklisted/">why an IP is blacklisted</a> before you ask a list to remove it.</p>
</div>
""",
    "blacklist-check": """<h2>What a listing means, and how to clear it</h2>
<div class="leak-copy">
<p>A row that says listed means that list is publishing the address right now. It does not say why, and the lists do not have to agree. Read the name. SpamCop and Barracuda are usually reacting to spam sent from the address, or from a URL it hosted. UCEPROTECT Level 1 is that one address. Level 2 is a wider block, so a neighbour on the same provider can put you on it. SORBS keeps separate spam and web lists. Abuse.ch SSLBL is about certificates used by malware, not a normal newsletter. NordSpam is a smaller spam list. AbuseIPDB is a confidence score from reports, not one of those DNS lists.</p>
<p>Typical causes are a compromised mailbox or web form, an open relay, a PC that should not send mail directly, or a shared address whose previous tenant was listed. A VPN exit and a cloud NAT address collect other people's history. <a href="/guides/why-is-my-vpn-ip-blacklisted/">A shared VPN address</a> is often easier to replace than to delist. Stop whatever caused the listing before you ask for removal, or the address goes straight back on.</p>
<p>Removal is per list. SpamCop expires on its own once the spam stops. Barracuda's removal form is free. UCEPROTECT Level 1 expires. Level 2 needs the whole range to go quiet, and they also sell a faster removal you do not have to buy. This page does not query Spamhaus. On the full lookup those rows say not checked, which is not a clearance. Use <a href="https://check.spamhaus.org/">Spamhaus's own lookup</a> before you tell anyone the address is clean. After a removal, <a href="/guides/monitor-ip-blacklist/">monitoring an IP blacklist</a> is how you hear about the next one. The longer walk-through is <a href="/guides/why-is-my-ip-blacklisted/">why an IP is blacklisted</a>.</p>
</div>
""",
    "dns-lookup": """<h2>Reading the records when mail fails</h2>
<div class="leak-copy">
<p>When mail fails, the records that matter are MX, TXT, and the names those MX hosts resolve to. MX says who receives mail for the domain. It does not authorise who may send it. SPF is a TXT record on the domain itself, and it starts with <code>v=spf1</code>. DMARC is not on that same name. It is a TXT record at <code>_dmarc</code> plus the domain, so a lookup of the bare domain will not show the policy. Look up <code>_dmarc.example.com</code> here, or use the <a href="/tools/dmarc-check/">DMARC check</a>.</p>
<p>A missing A or AAAA record matters when something is supposed to answer on that name. No MX, and no A record either, means the domain does not receive mail in the usual way. Two TXT records that both start with <code>v=spf1</code> are a permanent error. Receivers are not allowed to guess which one you meant, so merge them into one. An SPF record that follows too many <code>include</code>, <code>a</code>, <code>mx</code>, <code>exists</code>, or <code>redirect</code> mechanisms hits the ten-lookup limit and returns the same permanent error, which fails SPF for every message. <a href="/guides/spf-record-explained/">The SPF guide</a> walks through the syntax and that limit.</p>
<p>If a record you have just published is missing, wait out the old TTL before you treat the lookup as wrong. This page asks a public resolver from your browser, so it shows what that resolver currently has. That can lag the provider's own nameservers by the TTL. For <code>p=none</code>, quarantine, and reject, and for mail that passes SPF on the wrong domain, read <a href="/guides/fix-dmarc-failures/">how to fix DMARC failures</a>. Open the actual aggregate file in the <a href="/tools/dmarc-report-viewer/">DMARC XML report viewer</a>.</p>
</div>
""",
    "asn-lookup": """<h2>What the network name is for</h2>
<div class="leak-copy">
<p>The ASN is the network, not the building and not a single server. AS15169 is Google, AS13335 is Cloudflare, and AS16509 is Amazon. The operator tells you whether an address is a home ISP, a cloud host, a CDN, or a network that sells VPN exits, and that changes the next step. A datacentre ASN on a login that should be home broadband is normal for a VPN and odd for a session you expected to be residential. A home ISP ASN on a mail server usually means the server is on a residential connection, which many receivers refuse even when no blacklist is involved.</p>
<p>The name on this page is the registry name from RDAP. It is often the legal entity, not the brand on the website. The country is where the network is registered, not where every address is used. Anycast and cloud regions break that assumption, so do not argue with a customer from the country field alone.</p>
<p>If one address is listed, check whether the listing is that address or the surrounding range. A range listing belongs to the operator as well as to you, and removing a single IP will not clear it. Open the <a href="/tools/ip-lookup/">IP lookup</a> when you need the hostname and the AbuseIPDB score for one address. The ASN will not tell you whether mail from that network passes SPF. For a shared exit, read <a href="/guides/why-is-my-vpn-ip-blacklisted/">why a VPN IP is blacklisted</a>. For a listing of an address you control, start with <a href="/guides/why-is-my-ip-blacklisted/">why an IP is blacklisted</a>.</p>
</div>
""",
    "dmarc-check": """<h2>permerror, lookup limits, and alignment</h2>
<div class="leak-copy">
<p>Start with three questions. Is there exactly one TXT record beginning <code>v=spf1</code>? Is there a TXT record at <code>_dmarc</code> plus the domain beginning <code>v=DMARC1</code>? Do the MX hosts exist? The form on this page shows TXT records for the name you type. Enter <code>_dmarc.example.com</code> when you want the policy record itself. The bare domain will not contain it.</p>
<p><code>permerror</code> means the receiver could not evaluate the record, so the result is neither a clean pass nor an ordinary fail. Two SPF records, a syntax error, or more than ten DNS lookups inside SPF all produce it. <code>include</code> is the usual way to spend that budget, and each include inside an include counts as well. A permanent error fails closed. Fix it before you tighten DMARC, because a broken SPF cannot save a message whose DKIM also fails. <a href="/guides/spf-record-explained/">The SPF guide</a> counts the mechanisms.</p>
<p>Alignment is separate from a bare pass. SPF can pass for the envelope domain while From is a different domain. DKIM can pass for the signing domain while From is yours. DMARC fails in both cases unless one of those passing domains aligns with From. Relaxed alignment, the default, allows a subdomain. Strict alignment (<code>aspf=s</code> or <code>adkim=s</code>) does not. <code>p=none</code> does not block anything. It asks for reports. Read those files in the <a href="/tools/dmarc-report-viewer/">DMARC XML report viewer</a>, and follow <a href="/guides/fix-dmarc-failures/">how to fix DMARC failures</a> for the order to change the policy.</p>
</div>
""",
    "header-analyzer": """<h2>Reading the Received chain</h2>
<div class="leak-copy">
<p>Read <code>Received</code> from the bottom of the header upwards. Each server adds its line at the top, so the earliest lines you can trust are the ones your own mail server, or your provider, wrote. A line the sender invented can sit further down and name any address they like. Trust the first public address that a server you control recorded as the connecting client. Addresses in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and 127.0.0.0/8 are internal hops. They are not the Internet source.</p>
<p>The sending IP is usually in square brackets on that line, beside the hostname the client gave. The hostname can be a lie. The address in brackets is what the receiving server saw on the connection. Look that address up, then compare it with <code>Authentication-Results</code> added by your provider. SPF, DKIM, and DMARC results that the sender added themselves are not evidence. <a href="/guides/read-email-headers/">How to read email headers</a> shows where Gmail, Outlook, and Apple Mail hide the full header, and how a forged From differs from a failed DMARC result.</p>
<p>If the message was forwarded, the earliest external address may be the forwarder, not the person who wrote it. DKIM can still name the signing domain when the signature survived. Paste the header block, not the body of the message. This page lists the IPv4 addresses it finds. Open each one in the <a href="/tools/ip-lookup/">IP lookup</a>, and use the <a href="/tools/blacklist-check/">blacklist check</a> when the path looks wrong. Failures of alignment are covered in <a href="/guides/fix-dmarc-failures/">how to fix DMARC failures</a>.</p>
</div>
""",
    "bulk-check": """<h2>Working through a short list</h2>
<div class="leak-copy">
<p>Use the preview when a log, a spreadsheet, or a header has given you a handful of addresses and you need the network owner before you decide which ones deserve a full lookup. Paste one address per line. The preview keeps the first five addresses and asks, from your browser, which organisation announces each one. It does not check blacklists and it does not fetch an AbuseIPDB score. Open an address in the <a href="/tools/blacklist-check/">blacklist check</a> when you need that.</p>
<p>Five is a preview on purpose. A spam feed or a whole day's firewall log does not belong in the box. The full bulk tool, after you confirm an email address, accepts 25 per request. Split anything larger. Do not paste addresses you are not allowed to look up. Duplicates waste the slots. Private addresses such as 10.x, 192.168.x, and 172.16.x through 172.31.x will not have a useful public organisation, so take them out before you start.</p>
<p>When the organisation is a cloud provider or a VPN network, treat the row as shared infrastructure until a blacklist check says otherwise. A residential ISP next to a host that is supposed to be a mail server means that server is on a home connection. For a list that came out of DMARC reports, group the rows by organisation. One Microsoft range plus one unknown VPS is a different problem from twenty unrelated addresses. <a href="/guides/why-is-my-ip-blacklisted/">Why an IP is blacklisted</a> explains the next step once you open a single address, and <a href="/guides/monitor-ip-blacklist/">monitoring a blacklist</a> is how you watch the ones you keep.</p>
</div>
""",
    "dmarc-report-viewer": """<h2>How to read an aggregate report</h2>
<div class="leak-copy">
<p>An aggregate report is the XML a receiver sends to the <code>rua</code> address in your DMARC record. It is not the message. There is no body and no subject. It counts messages that used your domain in From, grouped by source IP, with the SPF and DKIM results and whether each one aligned. Google, Microsoft, Yahoo, and others usually send one file a day, as <code>.xml.gz</code> or inside a <code>.zip</code>. Drop the file as it arrived.</p>
<p>The pass rate is the share of messages where SPF or DKIM passed and aligned. A fail on one check is normal when the other passes. Forwarded mail often fails SPF and still passes DMARC on DKIM. A source that fails both, in any real volume, is either a system you forgot to authorise or someone spoofing the domain. The IP and the envelope-from on the detail row separate those. A sender you recognise, with your domain in the envelope, needs an SPF include or a DKIM key. An envelope on a domain you do not own, while your policy is still <code>none</code>, is spoofing you are not yet asking receivers to refuse.</p>
<p>Disposition is what the receiver says it did: none, quarantine, or reject. Under <code>p=none</code> it stays none even when the row failed, because you asked them not to act. That is not the same as the mail being fine. If the only failures are sources you do not recognise, read <a href="/guides/fix-dmarc-failures/">how to fix DMARC failures</a> before you move to quarantine. If a source you do recognise is failing, fix that sender first. The <a href="/tools/dmarc-check/">DMARC check</a> shows the TXT records, and <a href="/guides/spf-record-explained/">the SPF guide</a> covers a record that returns an error instead of a pass.</p>
</div>
""",
}

for _tool in TOOLS:
    if _tool["slug"] in TOOL_TIPS:
        _tool["tips_html"] = TOOL_TIPS[_tool["slug"]]


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def esc(value):
    return html.escape(value or "", quote=True)


def watch_cta(target, kinds):
    """Static 'Watch this address' card. kinds is blacklist and/or dns."""
    safe_target = esc(target)
    if "dns" in kinds:
        detail = (
            "Free email when the SPF, DMARC, DKIM or MX records for %s change, "
            "or when it is listed or delisted on a public blacklist. "
            "We only write when something changes, after you confirm."
        ) % safe_target
    else:
        detail = (
            "Free email when %s is listed or delisted on a public blacklist. "
            "We only write when something changes, after you confirm."
        ) % safe_target
    href = "/watch/?target=%s&kinds=%s" % (quote(target, safe=""), quote(",".join(kinds), safe=","))
    return """<aside class="watch-cta">
    <div>
        <p class="watch-kicker">Free email alert</p>
        <h2>Watch this address</h2>
        <p>%s</p>
    </div>
    <a class="ix-btn pri" href="%s">Watch %s</a>
</aside>
""" % (detail, esc(href), safe_target)


def footer():
    return """
<footer>
    <div class="wrap">
        <div class="fgrid">
            <div>
                <a class="logo" href="/"><span class="ix">IX</span>ignixip</a>
                <p class="footer-blurb">Free IP, DNS and blacklist intelligence. A community tool by Ignix.</p>
            </div>
            <div>
                <h4>Tools</h4>
                <ul>
                    <li><a href="/tools/ip-lookup/">IP lookup</a></li>
                    <li><a href="/tools/webrtc-leak-test/">WebRTC leak test</a></li>
                    <li><a href="/tools/vpn-check/">VPN check</a></li>
                    <li><a href="/tools/dns-lookup/">DNS lookup</a></li>
                    <li><a href="/tools/asn-lookup/">ASN lookup</a></li>
                    <li><a href="/tools/blacklist-check/">Blacklist check</a></li>
                    <li><a href="/tools/dmarc-check/">DMARC check</a></li>
                    <li><a href="/tools/header-analyzer/">Header analyser</a></li>
                    <li><a href="/tools/dmarc-report-viewer/">DMARC report viewer</a></li>
                    <li><a href="/tools/bulk-check/">Bulk check</a></li>
                </ul>
            </div>
            <div>
                <h4>Network</h4>
                <ul>
                    <li><a href="/ip/8.8.8.8/">8.8.8.8</a></li>
                    <li><a href="/ip/1.1.1.1/">1.1.1.1</a></li>
                    <li><a href="/asn/AS15169/">AS15169 Google</a></li>
                    <li><a href="/asn/AS13335/">AS13335 Cloudflare</a></li>
                    <li><a href="/my-ip.html">What is my IP</a></li>
                </ul>
            </div>
            <div>
                <h4>More</h4>
                <ul>
                    <li><a href="/watch/">Watch</a></li>
                    <li><a href="/privacy/">Privacy</a></li>
                    <li><a href="https://ignix.co.uk">Ignix</a></li>
                    <li><a href="/api.html">API</a></li>
                    <li><a href="/guides/">Guides</a></li>
                    <li><a href="/resources/live-threat-maps/">Live threat maps</a></li>
                    <li><a href="/guide.html">Blacklist guide</a></li>
                    <li><a href="/dmarc.html">DMARC reports</a></li>
                    <li><a href="/">Home</a></li>
                </ul>
            </div>
        </div>
        <div class="legal"><span>© 2026 Ignix. All rights reserved.</span><span>Data sources: public DNS, RDAP, AbuseIPDB</span></div>
    </div>
</footer>
"""


def header(current=""):
    guides_attrs = ' class="on"' if current == "guides" else ""
    maps_attrs = ' class="on"' if current == "maps" else ""
    return """
<header>
    <div class="wrap nav">
        <a class="logo" href="/"><span class="ix">IX</span>ignixip</a>
        <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="site-links" onclick="var open=document.body.classList.toggle('nav-open');this.setAttribute('aria-expanded',open?'true':'false')">Menu</button>
        <nav class="links" id="site-links" onclick="document.body.classList.remove('nav-open')">
            <a href="/">Lookup</a>
            <a href="/tools/ip-lookup/">Tools</a>
            <a href="/guides/"%s>Guides</a>
            <a href="/resources/live-threat-maps/"%s>Threat maps</a>
            <a href="/watch/">Watch</a>
            <a href="/my-ip.html">What is my IP</a>
            <a href="/#faq">FAQ</a>
            <a href="/api.html">API</a>
        </nav>
        <a class="nav-cta" href="/tools/bulk-check/">Bulk check — free</a>
    </div>
</header>
""" % (guides_attrs, maps_attrs)


def json_ld(obj):
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c")


def faq_block(faqs):
    items = []
    html_bits = []
    for q, a in faqs:
        items.append({"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}})
        html_bits.append("<details><summary>%s</summary><p>%s</p></details>" % (esc(q), esc(a)))
    return items, "\n".join(html_bits)


SITE_HEAD = """    <link rel="icon" href="/favicon.ico" sizes="any">
    <link rel="icon" href="/favicon-32x32.png" type="image/png" sizes="32x32">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <link rel="manifest" href="/site.webmanifest">
    <meta property="og:image" content="https://ignixip.com/og-image.png">
    <meta property="og:image:width" content="1200">
    <meta property="og:image:height" content="630">
    <meta property="og:image:alt" content="ignixip — free IP, DNS, blacklist and email auth tools">
    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:image" content="https://ignixip.com/og-image.png">
"""


def page(title, description, canonical, body, graph, extra_scripts="", og_type="website", current="", include_embed=True, published="", extra_head=""):
    extra_meta = ""
    if published:
        extra_meta = '    <meta property="article:published_time" content="%s">\n' % esc(published)
    tail = extra_scripts
    if include_embed:
        tail += '<script src="/indexed.js"></script>\n<script src="/share.js"></script>\n<script src="/embed.js"></script>\n'
    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>%s</title>
    <meta name="description" content="%s">
    <link rel="canonical" href="%s">
    <meta property="og:title" content="%s">
    <meta property="og:description" content="%s">
    <meta property="og:url" content="%s">
    <meta property="og:type" content="%s">
%s%s    <link rel="stylesheet" href="/site.css">
%s    <script type="application/ld+json">%s</script>
</head>
<body>
%s
<main class="seo"><div class="wrap">
%s
</div></main>
%s
%s</body>
</html>
""" % (esc(title), esc(description), esc(canonical), esc(title), esc(description), esc(canonical), esc(og_type), SITE_HEAD, extra_meta, extra_head, json_ld(graph), header(current), body, footer(), tail)


def widget(kind, value, placeholder, button, textarea=False, auto=False):
    field = (
        '<textarea data-query rows="6" placeholder="%s" aria-label="%s">%s</textarea>' % (esc(placeholder), esc(" ".join(placeholder.split())), esc(value))
        if textarea
        else '<input data-query value="%s" placeholder="%s" aria-label="%s" autocomplete="off">' % (esc(value), esc(placeholder), esc(placeholder))
    )
    return """
<div class="widget" data-embed="%s" data-auto="%s">
    <form class="search" action="/">
        %s
        <button class="ix-btn pri" type="submit">%s</button>
    </form>
    <div data-results></div>
</div>
""" % (esc(kind), "1" if auto else "0", field, esc(button))


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def ip_page(row, asn_link):
    ip = row["ip"].strip()
    name = row["name"].strip()
    about = row["about"].strip()
    canonical = "%s/ip/%s/" % (ORIGIN, ip)
    title = "%s %s — IP lookup | ignixip" % (ip, name)
    description = "%s (%s). %s Run a live lookup for the current organisation and AbuseIPDB score." % (ip, name, about)
    faqs = [
        ("What is %s?" % ip, about),
        ("Who publishes %s?" % name, "%s is the service name we use for this address. The live lookup below shows the organisation currently announced for it." % name),
        ("How do I see blacklist status?", "Open the full report from the result card. Spamhaus is not part of the quick check on this page."),
    ]
    faq_json, faq_html = faq_block(faqs)
    facts = [
        ("Address", esc(ip)),
        ("Known as", esc(name)),
    ]
    if asn_link:
        facts.append(("Network", '<a href="/asn/%s/">%s</a>' % (esc(asn_link), esc(asn_link))))
    bits = ["<dt>%s</dt><dd>%s</dd>" % (esc(k), v) for k, v in facts]
    body = """
<h1>%s</h1>
<p class="lead">%s</p>
<dl class="seo-dl">%s</dl>
%s
<h2>Live lookup</h2>
%s
<h2>Questions</h2>
%s
""" % (esc("%s — %s" % (ip, name)), esc(about), "".join(bits), watch_cta(ip, ["blacklist"]), widget("ip", ip, "IP address", "Look up", auto=True), faq_html)
    graph = [
        {"@type": "WebPage", "@id": canonical, "url": canonical, "name": title, "description": description},
        {"@type": "FAQPage", "mainEntity": faq_json},
    ]
    return page(title, description, canonical, body, {"@context": "https://schema.org", "@graph": graph})


def asn_page(row):
    num = str(row["asn"]).strip()
    label = "AS" + num
    name = row["name"].strip()
    country = row["country"].strip()
    about = row["about"].strip()
    canonical = "%s/asn/%s/" % (ORIGIN, label)
    title = "%s %s — ASN lookup | ignixip" % (label, name)
    description = "%s is %s, %s. %s" % (label, name, country, about)
    faqs = [
        ("Who operates %s?" % label, "%s is registered as %s, %s. %s" % (label, name, country, about)),
        ("Which country is listed?", "We publish %s for %s. The live RDAP card shows the registry name returned when you load the page." % (country, name)),
        ("How is this different from an IP lookup?", "An ASN is the whole network. An IP lookup is one address inside some network. IP pages link here when we know the ASN."),
    ]
    faq_json, faq_html = faq_block(faqs)
    bits = "".join("<dt>%s</dt><dd>%s</dd>" % (esc(k), esc(v)) for k, v in (("ASN", label), ("Operator", name), ("Country", country)))
    body = """
<h1>%s</h1>
<p class="lead">%s</p>
<dl class="seo-dl">%s</dl>
<h2>Live registration lookup</h2>
%s
<h2>Questions</h2>
%s
""" % (esc("%s — %s" % (label, name)), esc(about), bits, widget("asn", label, "AS15169", "Look up", auto=True), faq_html)
    graph = [
        {"@type": "WebPage", "@id": canonical, "url": canonical, "name": title, "description": description},
        {"@type": "FAQPage", "mainEntity": faq_json},
    ]
    return page(title, description, canonical, body, {"@context": "https://schema.org", "@graph": graph})


def tool_guide_links(slug, guides):
    matches = [guide for guide in guides if slug in guide.get("tools", [])]
    if not matches:
        return ""
    bits = ['<a href="/guides/%s/">%s</a>' % (esc(guide["slug"]), esc(guide["h1"])) for guide in matches]
    label = "Guide" if len(matches) == 1 else "Guides"
    if len(bits) == 1:
        joined = bits[0]
    elif len(bits) == 2:
        joined = "%s and %s" % (bits[0], bits[1])
    else:
        joined = "%s and %s" % (", ".join(bits[:-1]), bits[-1])
    return "<p>%s: %s.</p>\n" % (label, joined)


def webrtc_sections():
    return """
<h2>Run the test</h2>
<div class="widget leak-tool" id="webrtc-leak">
    <div id="leak-result" aria-live="polite">
        <p class="leak-pending">Checking this browser…</p>
    </div>
    <button class="ix-btn pri" type="button" id="leak-again">Test again</button>
</div>
<noscript><p>This test needs JavaScript. It still does not send a result to ignixip.</p></noscript>
<h2>What the result means</h2>
<div class="leak-copy">
<p>The test creates an <code>RTCPeerConnection</code> and asks <code>stun.l.google.com:19302</code> and <code>stun.cloudflare.com:3478</code> for ICE candidates. A server-reflexive candidate (<code>srflx</code>) is a public IPv4 or IPv6 address that a STUN server sees. The page compares those public addresses with the address from <a href="/my-ip.html">What is my IP</a>, which comes from <code>api.ipify.org</code>.</p>
<ul>
<li><strong>No leak.</strong> Every public address WebRTC showed is that same address, or WebRTC showed no public address.</li>
<li><strong>Possible leak: WebRTC shows a different public IP.</strong> At least one public address is different. A VPN or proxy is not covering that path. An extra IPv6 address counts when this site sees only IPv4.</li>
<li><strong>WebRTC blocked/disabled.</strong> Your browser produced no candidates.</li>
</ul>
<p>A hostname ending in <code>.local</code> is mDNS. It stands in for a local address so the page does not learn that address. It is not a public IP, and it is not a leak. A private address such as <code>192.168.1.1</code> is on your own network and is not the public address this comparison uses.</p>
<h2>How to stop a leak</h2>
<p>Where the tunnel sits decides what works.</p>
<ul>
<li><strong>VPN application.</strong> Turn on its WebRTC or leak-protection setting if it has one. The name differs by app. A VPN that covers the whole system usually makes the reflexive address match the exit this site sees. A proxy used only for website requests often leaves STUN on UDP outside that proxy, so the reflexive address can still be the one your provider assigned.</li>
<li><strong>Firefox.</strong> In <code>about:config</code>, set <code>media.peerconnection.enabled</code> to <code>false</code> to turn WebRTC off. This test should then report it blocked. To keep WebRTC on but stop it using a path outside a proxy you configured, set <code>media.peerconnection.ice.proxy_only</code> to <code>true</code>. Setting <code>media.peerconnection.ice.relay_only</code> to <code>true</code> drops host and reflexive addresses. A TURN server on that path still sees the public address.</li>
<li><strong>Chrome.</strong> Settings has no WebRTC switch. The control is the <code>WebRtcIPHandling</code> policy. <code>disable_non_proxied_udp</code> sends WebRTC through a configured proxy. <code>default_public_interface_only</code> uses only the default route, which is the VPN exit when the VPN covers the whole system. An extension can set that policy. mDNS already hides LAN addresses. It does not hide a public reflexive address.</li>
</ul>
<p>If the address this site sees is a shared VPN exit, and a website or a mail server is refusing it, that is a listing of the exit, not a WebRTC leak. Read <a href="/guides/why-is-my-vpn-ip-blacklisted/">why a VPN IP is blacklisted</a>.</p>
<p>Nothing from this test is sent to ignixip. The only requests the test adds are those two STUN servers and <code>api.ipify.org</code>, the same IP detection <a href="/my-ip.html">What is my IP</a> uses. Candidate addresses stay in this page.</p>
<p>The <a href="/tools/vpn-check/">VPN check</a> runs this WebRTC test together with the public address and a DNS leak test.</p>
</div>
"""


def vpncheck_sections():
    return """
<div id="vpn-check" class="vpn-check" aria-busy="true">
    <div id="vpn-summary" class="vpn-summary pending" data-summary="pending" role="status">
        <p class="vpn-summary-title">Checking this connection…</p>
    </div>
    <div class="vpn-cards">
        <section class="vpn-card" id="vpn-ip" aria-labelledby="vpn-ip-title">
            <h2 id="vpn-ip-title">Public IP</h2>
            <div id="vpn-ip-body"><p class="vpn-pending">Checking the address this connection uses…</p></div>
        </section>
        <section class="vpn-card" id="vpn-dns" aria-labelledby="vpn-dns-title">
            <h2 id="vpn-dns-title">DNS</h2>
            <div id="vpn-dns-body"><p class="vpn-pending">Checking which resolvers answered…</p></div>
        </section>
        <section class="vpn-card vpn-card-webrtc" id="vpn-webrtc" aria-labelledby="vpn-webrtc-title">
            <h2 id="vpn-webrtc-title">WebRTC</h2>
            <p class="vpn-card-lead">This card is the <a href="/tools/webrtc-leak-test/">WebRTC leak test</a>. A hostname ending in .local is not a leak.</p>
            <div class="widget leak-tool" id="webrtc-leak">
                <div id="leak-result" aria-live="polite">
                    <p class="leak-pending">Checking this browser…</p>
                </div>
                <button class="ix-btn pri" type="button" id="leak-again">Test again</button>
            </div>
        </section>
    </div>
    <button class="ix-btn pri" type="button" id="vpn-again">Check again</button>
</div>
<noscript><p>This check needs JavaScript. It still does not add a tracker.</p></noscript>
<h2>What the result means</h2>
<div class="leak-copy">
<p><strong>Public IP.</strong> The card names the address, the ISP or organisation, and the country returned for this connection. It then says what sites will likely think: a home connection, a VPN, a datacentre, or Tor. The lookup link opens the full report for that address.</p>
<p><strong>DNS.</strong> Your browser looks up six random names. The resolvers that ask about those names are listed. If a resolver belongs to your ISP while the public address is a VPN, a datacentre, or Tor, that is a DNS leak. A resolver that matches the public address network, or a chosen DNS provider such as Cloudflare, Google, or Quad9, is not a leak. Compare the resolver organisation and ASN with the public-address card.</p>
<p><strong>WebRTC.</strong> The card above is the same test as the <a href="/tools/webrtc-leak-test/">WebRTC leak test</a>, including the same script. A public address that differs from the one <code>api.ipify.org</code> reports is a possible leak. A name ending in <code>.local</code> is not.</p>
<h2>What this page sends</h2>
<p>The WebRTC test creates an <code>RTCPeerConnection</code> and asks <code>stun.l.google.com:19302</code> and <code>stun.cloudflare.com:3478</code> for ICE candidates. It also asks <code>api.ipify.org</code> for the address this page sees, the same service as <a href="/my-ip.html">What is my IP</a>. Candidate addresses stay in the page.</p>
<p>The public-address check requests <code>https://tools.ignixip.com/api/vpncheck</code>. That server sees the IP this browser uses to reach it. The DNS check picks a random 16-character name and loads <code>https://&lt;token&gt;-1.dl.ignixip.com/</code> through <code>-6</code>. Those loads are expected to fail. It then asks <code>https://tools.ignixip.com/api/dnsleak/&lt;token&gt;</code> which resolvers queried the name. The token is kept for about 10 minutes so the result can be read, then dropped. This page does not add a tracker.</p>
<p>If the public address is a VPN or a datacentre, sites and mail servers may refuse it because the exit is shared. Read <a href="/guides/why-is-my-vpn-ip-blacklisted/">why a VPN IP is blacklisted</a>.</p>
</div>
"""


def dmarc_report_sections():
    return """
<p class="client-note">The file is parsed entirely in your browser and is never uploaded. Nothing from the report is written into the URL. After the XML is read, each source IP is looked up so the page can name the network. Only that address is sent.</p>
<div class="dmarc-tool" id="dmarc-report">
    <div class="drop-zone" id="drop-zone" role="button" tabindex="0">
        <div class="drop-zone-icon">XML</div>
        <div class="drop-zone-text">Drop a DMARC aggregate report here, or click to choose files</div>
        <div class="drop-zone-hint">.xml, .xml.gz or .zip. Several files are fine. They stay in this browser.</div>
        <input type="file" id="file-input" accept=".xml,.gz,.zip,application/gzip,application/zip,text/xml,application/xml" multiple aria-label="DMARC aggregate report files">
    </div>
    <div class="file-list" id="file-list"></div>
    <div id="analysis-output"></div>
</div>
"""


def opening_script(tool):
    if tool.get("client") == "dmarc-report":
        # Drop any query or hash before it can be copied. The report is never read from the URL.
        return """<script>
(function () {
    var raw = '';
    try { raw = new URLSearchParams(location.search).get('q') || ''; } catch (e) {}
    if (raw) {
        document.addEventListener('DOMContentLoaded', function () {
            var host = document.getElementById('dmarc-report') || document.body;
            if (!host || host.querySelector('.rejected-query')) return;
            var note = document.createElement('div');
            note.className = 'error-card rejected-query';
            note.textContent = 'Could not look up "' + raw + '"';
            host.insertBefore(note, host.firstChild);
        });
    }
    if (location.search || (location.hash && location.hash.length > 1)) history.replaceState({}, '', location.pathname);
})();
</script>
"""
    return """<script>
if (/[?&]q=/.test(location.search)) {
    var shareRobots = document.createElement('meta');
    shareRobots.name = 'robots';
    shareRobots.content = 'noindex, follow';
    document.head.appendChild(shareRobots);
}
</script>
"""


def tool_page(tool, guides):
    canonical = "%s/tools/%s/" % (ORIGIN, tool["slug"])
    title = "%s | ignixip" % tool["title"]
    faq_json, faq_html = faq_block(tool["faqs"])
    body_html = tool["body"] if tool.get("body_html") else esc(tool["body"])
    note = tool.get("note_html") or ""
    tips = (tool.get("tips_html") or "").strip()
    if tips:
        tips = "\n" + tips + "\n"
    links = "" if tool.get("client") in ("webrtc", "vpncheck") else tool_guide_links(tool["slug"], guides)
    if tool.get("client") == "webrtc":
        middle = webrtc_sections()
    elif tool.get("client") == "vpncheck":
        middle = vpncheck_sections()
    elif tool.get("client") == "dmarc-report":
        middle = links + dmarc_report_sections()
    else:
        middle = "%s%s<h2>Use the tool</h2>\n%s" % (
            note,
            links,
            widget(tool["embed"], "", tool["placeholder"], tool["button"], textarea=tool.get("textarea", False), auto=False),
        )
    body = """
%s
<h1>%s</h1>
<p class="lead">%s</p>
<p>%s</p>
%s
%s
<h2>Questions</h2>
%s
""" % (opening_script(tool), esc(tool["h1"]), esc(tool["lead"]), body_html, middle, tips, faq_html)
    graph = [
        {
            "@type": "WebApplication",
            "name": "ignixip " + tool["h1"],
            "url": canonical,
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Web",
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "description": tool["description"],
        },
        {"@type": "FAQPage", "mainEntity": faq_json},
    ]
    extra_head = ""
    if tool.get("client") == "webrtc":
        extra = '<script src="/webrtc-leak.js"></script>\n'
    elif tool.get("client") == "vpncheck":
        extra = '<script src="/webrtc-leak.js"></script>\n<script src="/vpn-check.js"></script>\n'
    elif tool.get("client") == "dmarc-report":
        extra_head = '    <link rel="stylesheet" href="/dmarc-report.css">\n'
        extra = '<script src="/watch-cta.js"></script>\n<script src="/dmarc-report.js"></script>\n'
    elif tool.get("embed") in ("dns", "dmarc"):
        extra = '<script src="/watch-cta.js"></script>\n'
    else:
        extra = ""
    return page(title, tool["description"], canonical, body, {"@context": "https://schema.org", "@graph": graph}, extra, extra_head=extra_head)


IP_ASN = {
    "8.8.8.8": "AS15169", "8.8.4.4": "AS15169",
    "1.1.1.1": "AS13335", "1.0.0.1": "AS13335", "1.1.1.2": "AS13335", "1.1.1.3": "AS13335",
    "9.9.9.9": "AS19281", "9.9.9.10": "AS19281", "149.112.112.112": "AS19281",
    "208.67.222.222": "AS36692", "208.67.220.220": "AS36692", "208.67.222.123": "AS36692", "208.67.220.123": "AS36692",
    "151.101.1.1": "AS54113", "151.101.65.1": "AS54113", "151.101.129.1": "AS54113", "151.101.193.1": "AS54113",
}


def refresh_asns(rows):
    for row in rows:
        url = "https://rdap.org/autnum/" + row["asn"]
        try:
            with urllib.request.urlopen(url, timeout=12) as response:
                payload = json.loads(response.read().decode("utf-8", "replace"))
            name = (payload.get("name") or "").strip()
            if name:
                row["name"] = name.split(" - ")[0][:80]
                row["about"] = "%s operates %s. Registry name: %s." % (row["name"], "AS" + row["asn"], name[:120])
                print("refreshed", row["asn"], row["name"])
        except Exception as exc:
            print("keep", row["asn"], exc.__class__.__name__)
    return rows


def write_tsv(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


EXTERNAL_HOSTS = {
    "www.rfc-editor.org",
    "check.spamhaus.org",
    "www.spamhaus.org",
    "www.barracudacentral.org",
    "www.spamcop.net",
    "www.uceprotect.net",
    "support.google.com",
    "knowledge.workspace.google.com",
    "learn.microsoft.com",
    "support.microsoft.com",
    "livethreatmap.radware.com",
    "threatmap.checkpoint.com",
    "cybermap.kaspersky.com",
    "fortiguard.fortinet.com",
    "threatmap.bitdefender.com",
}


# Free public maps. Order is the order on the page. Descriptions are taken
# from each map's own page (title, meta description, or on-page labels).
THREAT_MAPS = [
    {
        "name": "Radware Live Threat Map",
        "who": "Radware",
        "text": "It presents near real-time information about cyberattacks as they occur, from Radware's global threat deception network and from cloud systems. The deception network is scattered honeypots, and the cloud systems send anonymised, sampled network and application attacks to Radware's Threat Research Center.",
        "href": "https://livethreatmap.radware.com/",
        "link": "Open the Radware map",
    },
    {
        "name": "Live Cyber Threat Map",
        "who": "Check Point",
        "text": "It shows a live feed of attacks, with a legend for malware, phishing and exploit. It also lists the countries and industries with the highest rate of attacks per organisation in the last day, and the malware types with the highest global impact.",
        "href": "https://threatmap.checkpoint.com/",
        "link": "Open the Check Point map",
    },
    {
        "name": "Kaspersky Cyberthreat live map",
        "who": "Kaspersky",
        "text": "It shows detections since 00:00 GMT, based on data from Kaspersky. The categories cover on-access and on-demand malware scans, mail and web antivirus, network attacks, vulnerability scans, anti-spam and ransomware.",
        "href": "https://cybermap.kaspersky.com/",
        "link": "Open the Kaspersky map",
    },
    {
        "name": "Outbreak Threat Map",
        "who": "FortiGuard Labs",
        "text": "It is a live view of global threat activity detected by FortiGuard sensors.",
        "href": "https://fortiguard.fortinet.com/threat-map",
        "link": "Open the FortiGuard map",
    },
    {
        "name": "Bitdefender Threat Map",
        "who": "Bitdefender",
        "text": "It lists live attacks, with a legend for attacks, infections and spam. Each row shows the time, the attack, the attack type, the attack country and the target country.",
        "href": "https://threatmap.bitdefender.com/",
        "link": "Open the Bitdefender map",
    },
]


def visible_words(fragment):
    text = re.sub(r"<[^>]+>", " ", fragment)
    text = html.unescape(text)
    return len(text.split())


def below_tool_words(tool):
    """Words of explanation under the tool, not counting the FAQ."""
    client = tool.get("client")
    if client == "webrtc":
        return visible_words(webrtc_sections().split("<h2>What the result means</h2>", 1)[-1])
    if client == "vpncheck":
        return visible_words(vpncheck_sections().split("<h2>What the result means</h2>", 1)[-1])
    return visible_words(tool.get("tips_html") or "")


def load_guides():
    manifest = ROOT / "data" / "guides" / "manifest.json"
    guides = json.loads(manifest.read_text(encoding="utf-8"))
    slugs = [guide["slug"] for guide in guides]
    if len(slugs) != len(set(slugs)):
        raise SystemExit("duplicate guide slug")
    for guide in guides:
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", guide["slug"]):
            raise SystemExit("bad guide slug: %s" % guide["slug"])
        body_path = ROOT / "data" / "guides" / (guide["slug"] + ".html")
        guide["body"] = body_path.read_text(encoding="utf-8").strip()
        for slug in guide["related"]:
            if slug not in slugs or slug == guide["slug"]:
                raise SystemExit("%s related guide missing: %s" % (guide["slug"], slug))
        if len(guide["related"]) < 1:
            raise SystemExit("%s needs a related guide" % guide["slug"])
    return guides


def guide_hrefs(fragment):
    return re.findall(r'href="([^"]+)"', fragment)


def check_guide_link(href, slugs):
    if href.startswith("mailto:"):
        if href != "mailto:hello@ignix.co.uk":
            raise SystemExit("unexpected mailto: %s" % href)
        return
    if href.startswith("/"):
        # Query strings are how the lookup and watch pages take a target.
        path = href.split("#", 1)[0].split("?", 1)[0] or "/"
        rel = path.strip("/")
        if path.startswith("/guides/"):
            slug = rel.split("/")[1] if rel != "guides" else ""
            if rel == "guides":
                return
            if slug not in slugs:
                raise SystemExit("unknown guide link %s" % href)
            return
        file_path = ROOT / rel
        index_path = ROOT / rel / "index.html"
        if file_path.is_file() or index_path.is_file():
            return
        raise SystemExit("internal link has no file: %s" % href)
    if href.startswith("https://"):
        host = href.split("/", 3)[2]
        if host not in EXTERNAL_HOSTS:
            raise SystemExit("external link host not allowed: %s" % href)
        return
    raise SystemExit("bad href: %s" % href)


def guide_article(guide, by_slug):
    cta = guide["cta"]
    check_guide_link(cta["href"], set(by_slug))
    for href in guide_hrefs(guide["body"]):
        check_guide_link(href, set(by_slug))
    cta_html = """<aside class="guide-cta">
    <div>
        <p class="guide-kicker">%s</p>
        <h2>%s</h2>
        <p>%s</p>
    </div>
    <a class="ix-btn pri" href="%s">%s</a>
</aside>""" % (esc(cta["kicker"]), esc(cta["heading"]), esc(cta["text"]), esc(cta["href"]), esc(cta["button"]))
    faq_json = []
    faq_html = ""
    if guide.get("faqs"):
        bits = []
        for item in guide["faqs"]:
            faq_json.append({"@type": "Question", "name": item["q"], "acceptedAnswer": {"@type": "Answer", "text": item["a"]}})
            bits.append("<details><summary>%s</summary><p>%s</p></details>" % (esc(item["q"]), esc(item["a"])))
        faq_html = "<h2>Questions</h2>\n" + "\n".join(bits)
    related_bits = []
    for slug in guide["related"][:2]:
        other = by_slug[slug]
        related_bits.append("<li><a href=\"/guides/%s/\">%s</a><span>%s</span></li>" % (esc(slug), esc(other["h1"]), esc(other["summary"])))
    related_html = "<h2>Related guides</h2>\n<ul class=\"guide-related\">\n%s\n</ul>" % "\n".join(related_bits)
    counted = " ".join([
        guide["h1"],
        guide["description"],
        guide["body"],
        cta["kicker"],
        cta["heading"],
        cta["text"],
        cta["button"],
    ])
    for item in guide.get("faqs", []):
        counted += " " + item["q"] + " " + item["a"]
    words = visible_words(counted)
    if not 700 <= words <= 1200:
        raise SystemExit("%s is %s words; keep guides between 700 and 1200" % (guide["slug"], words))
    print("guide", guide["slug"], "words", words)
    body = """<article class="guide">
<p class="guide-crumb"><a href="/guides/">Guides</a></p>
<h1>%s</h1>
<p class="lead">%s</p>
%s
%s
%s
%s
</article>""" % (esc(guide["h1"]), esc(guide["description"]), guide["body"], cta_html, faq_html, related_html)
    return body, faq_json


def write_guides(guides):
    by_slug = {guide["slug"]: guide for guide in guides}
    guides_root = ROOT / "guides"
    guides_root.mkdir(parents=True, exist_ok=True)
    keep = {guide["slug"] for guide in guides}
    for child in guides_root.iterdir():
        if child.is_dir() and child.name not in keep:
            shutil.rmtree(child)
    urls = []
    for guide in guides:
        canonical = "%s/guides/%s/" % (ORIGIN, guide["slug"])
        body, faq_json = guide_article(guide, by_slug)
        graph = [{
            "@type": "Article",
            "headline": guide["h1"],
            "description": guide["description"],
            "datePublished": guide["date"],
            "dateModified": guide["date"],
            "inLanguage": "en-GB",
            "author": {"@type": "Organization", "name": "ignixip", "url": ORIGIN + "/"},
            "publisher": {"@type": "Organization", "name": "ignixip", "url": ORIGIN + "/"},
            "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
            "url": canonical,
        }]
        if faq_json:
            graph.append({"@type": "FAQPage", "mainEntity": faq_json})
        write(
            guides_root / guide["slug"] / "index.html",
            page(guide["title"], guide["description"], canonical, body, {"@context": "https://schema.org", "@graph": graph}, og_type="article", current="guides", include_embed=False, published=guide["date"]),
        )
        urls.append(canonical)
    index_canonical = ORIGIN + "/guides/"
    cards = []
    for guide in guides:
        cards.append(
            '<a class="guide-card" href="/guides/%s/"><strong>%s</strong><span>%s</span></a>'
            % (esc(guide["slug"]), esc(guide["h1"]), esc(guide["summary"]))
        )
    index_body = """
<h1>Guides</h1>
<p class="lead">Short practical notes for a listed IP, a shared VPN address, reverse DNS on a mail server, a DMARC failure, an SPF record, a header that does not add up, and an address you want watched.</p>
<div class="guide-cards">
%s
</div>
""" % "\n".join(cards)
    index_title = "Guides for IP, DNS and mail | ignixip"
    index_description = "Short practical guides on blacklist removal, shared VPN addresses, reverse DNS, DMARC failures, SPF records, email headers, and watching an address for changes."
    graph = {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        "@id": index_canonical,
        "url": index_canonical,
        "name": index_title,
        "description": index_description,
        "mainEntity": {
            "@type": "ItemList",
            "itemListElement": [
                {"@type": "ListItem", "position": index + 1, "url": ORIGIN + "/guides/%s/" % guide["slug"], "name": guide["h1"]}
                for index, guide in enumerate(guides)
            ],
        },
    }
    write(guides_root / "index.html", page(index_title, index_description, index_canonical, index_body, graph, og_type="website", current="guides", include_embed=False))
    return [index_canonical] + urls


def threat_map_card(item):
    return """<article class="resource-card">
<h2>%s</h2>
<p class="resource-who">Run by %s</p>
<p>%s</p>
<p><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></p>
</article>""" % (esc(item["name"]), esc(item["who"]), esc(item["text"]), esc(item["href"]), esc(item["link"]))


def write_resources():
    for item in THREAT_MAPS:
        check_guide_link(item["href"], set())
    for href in ("/tools/ip-lookup/", "/tools/blacklist-check/", "/tools/vpn-check/"):
        check_guide_link(href, set())
    canonical = ORIGIN + "/resources/live-threat-maps/"
    title = "Live threat maps | ignixip"
    description = "Free public live cyber threat maps from Radware, Check Point, Kaspersky, FortiGuard Labs and Bitdefender. Each shows that company's own sample, not attacks on you."
    cards = "\n".join(threat_map_card(item) for item in THREAT_MAPS)
    body = """
<h1>Live threat maps</h1>
<p class="lead">These maps show sampled attack data from each company's own sensors and honeypots. They illustrate trends in what that company sees, rather than attacks on you. One map can look busy while another is quiet, because they do not watch the same networks.</p>
<div class="resource-cards">
%s
</div>
<p>To check your own address, use the <a href="/tools/ip-lookup/">IP lookup</a>, the <a href="/tools/blacklist-check/">blacklist check</a> and the <a href="/tools/vpn-check/">VPN check</a>.</p>
""" % cards
    graph = {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        "@id": canonical,
        "url": canonical,
        "name": title,
        "description": description,
        "inLanguage": "en-GB",
        "mainEntity": {
            "@type": "ItemList",
            "itemListElement": [
                {"@type": "ListItem", "position": index + 1, "name": item["name"], "url": item["href"]}
                for index, item in enumerate(THREAT_MAPS)
            ],
        },
    }
    write(
        ROOT / "resources" / "live-threat-maps" / "index.html",
        page(title, description, canonical, body, graph, og_type="website", current="maps", include_embed=False),
    )
    print("resource", "live-threat-maps", "maps", len(THREAT_MAPS))
    return [canonical]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true", help="Update ASN names from RDAP")
    args = parser.parse_args()
    guides = load_guides()
    ips = read_tsv(ROOT / "data" / "ips.tsv")
    asns = read_tsv(ROOT / "data" / "asns.tsv")
    if args.refresh:
        asns = refresh_asns(asns)
        write_tsv(ROOT / "data" / "asns.tsv", asns, ["asn", "name", "country", "about"])
    asn_ids = {"AS" + row["asn"] for row in asns}
    ip_urls = []
    for row in ips:
        asn = IP_ASN.get(row["ip"], "")
        if asn not in asn_ids:
            asn = ""
        write(ROOT / "ip" / row["ip"] / "index.html", ip_page(row, asn))
        ip_urls.append(ORIGIN + "/ip/%s/" % row["ip"])
    asn_urls = []
    for row in asns:
        write(ROOT / "asn" / ("AS" + row["asn"]) / "index.html", asn_page(row))
        asn_urls.append(ORIGIN + "/asn/AS%s/" % row["asn"])
    tool_urls = []
    for tool in TOOLS:
        write(ROOT / "tools" / tool["slug"] / "index.html", tool_page(tool, guides))
        tool_urls.append(ORIGIN + "/tools/%s/" % tool["slug"])
    guide_urls = write_guides(guides)
    resource_urls = write_resources()
    index = {
        "ips": {row["ip"]: True for row in ips},
        "asns": {"AS" + row["asn"]: True for row in asns},
    }
    write(ROOT / "indexed.js", "window.IGNIX_INDEX = %s;\n" % json.dumps(index, separators=(",", ":")))
    static = [
        ORIGIN + "/",
        ORIGIN + "/watch/",
        ORIGIN + "/privacy/",
        ORIGIN + "/my-ip.html",
        ORIGIN + "/check.html",
        ORIGIN + "/dmarc.html",
        ORIGIN + "/mail-auth.html",
        ORIGIN + "/guide.html",
        ORIGIN + "/threats.html",
        ORIGIN + "/summary.html",
        ORIGIN + "/search.html",
        ORIGIN + "/api.html",
    ]
    locs = static + guide_urls + resource_urls + tool_urls + ip_urls + asn_urls
    urlset = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for loc in locs:
        urlset.append("  <url><loc>%s</loc><lastmod>%s</lastmod></url>" % (esc(loc), TODAY))
    urlset.append("</urlset>\n")
    (ROOT / "sitemap.xml").write_text("\n".join(urlset), encoding="utf-8")
    robots = ROOT / "robots.txt"
    text = robots.read_text(encoding="utf-8") if robots.exists() else "User-agent: *\nAllow: /\n"
    if "Sitemap:" not in text:
        text = text.rstrip() + "\nSitemap: https://ignixip.com/sitemap.xml\n"
    robots.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    guide_slugs = {guide["slug"] for guide in guides}
    fragments = [webrtc_sections(), vpncheck_sections(), dmarc_report_sections()]
    for tool in TOOLS:
        fragments.append(tool.get("tips_html") or "")
        fragments.append(tool.get("note_html") or "")
        if tool.get("body_html"):
            fragments.append(tool["body"])
        below = below_tool_words(tool)
        print("tool", tool["slug"], "below", below)
        if tool.get("tips_html"):
            if not 200 <= below <= 300:
                raise SystemExit("%s tips are %s words; keep them between 200 and 300" % (tool["slug"], below))
        elif below < 200:
            raise SystemExit("%s has only %s words of explanation below the tool" % (tool["slug"], below))
    for fragment in fragments:
        for href in guide_hrefs(fragment):
            check_guide_link(href, guide_slugs)
    guide_src = (ROOT / "data" / "guides" / "fix-dmarc-failures.html").read_text(encoding="utf-8")
    if "/tools/dmarc-report-viewer/" not in guide_src:
        raise SystemExit("fix-dmarc-failures does not link to the report viewer")
    dmarc_check = (ROOT / "tools" / "dmarc-check" / "index.html").read_text(encoding="utf-8")
    if 'href="/tools/dmarc-report-viewer/"' not in dmarc_check:
        raise SystemExit("dmarc-check does not link to the report viewer")
    header_page = (ROOT / "tools" / "header-analyzer" / "index.html").read_text(encoding="utf-8")
    if "parsed 100% in your browser" not in header_page:
        raise SystemExit("header analyser is missing the client-side note")
    viewer_page = (ROOT / "tools" / "dmarc-report-viewer" / "index.html").read_text(encoding="utf-8")
    if 'rel="canonical" href="https://ignixip.com/tools/dmarc-report-viewer/"' not in viewer_page:
        raise SystemExit("report viewer is missing its canonical URL")
    if '"@type": "WebApplication"' not in viewer_page or '"@type": "FAQPage"' not in viewer_page:
        raise SystemExit("report viewer is missing structured data")
    required_links = (
        'href="/tools/webrtc-leak-test/"',
        'href="/tools/vpn-check/"',
    )
    for rel in ("index.html", "watch/index.html", "privacy/index.html", "my-ip.html"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for href in required_links:
            if href not in text:
                raise SystemExit("%s is missing %s" % (rel, href))
    for rel in ("index.html", "watch/index.html", "privacy/index.html"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        if 'href="/tools/dmarc-report-viewer/"' not in text:
            raise SystemExit("%s is missing the DMARC report viewer" % rel)
    print("internal links ok")
    print("ips", len(ips), "asns", len(asns), "tools", len(TOOLS), "guides", len(guides), "resources", len(resource_urls), "urls", len(locs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
