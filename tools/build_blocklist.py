#!/usr/bin/env python3
"""Build a Xô Ads blocklist .bin from hosts / AdGuard / plain-domain lists.

Examples:
  # Recommended starter list (OISD small, ~69k domains):
  python3 build_blocklist.py -o blocklist.bin https://small.oisd.nl/

  # Local files work too; --allow excludes a domain and its subdomains:
  python3 build_blocklist.py -o blocklist.bin --allow example.com mylist.txt

Delivering blocklist.bin to the device, two ways:
  1. Upload it in the web panel (simplest, works offline).
  2. Host it and paste the URL in the web UI. The URL MUST be https://
     with a certificate from a public CA the firmware knows: the device
     refuses plain http:// URLs and self-signed certificates. GitHub raw
     / GitHub Pages / any normal static host works. Serving the file from
     your PC with `python3 -m http.server` does NOT work as a firmware
     URL (it is http); that only helps you download the .bin on the PC
     and then send it through the panel upload.

Format: 16-byte header (magic DBLK1, u32le count, u32le crc32) followed by
sorted u64le FNV-1a hashes of normalized domains. Suffix semantics are
applied on-device, so "doubleclick.net" also blocks "ad.doubleclick.net".
That has a consequence for exclusions: there is no way to keep a parent
entry but unblock one subdomain, so --allow / @@ exceptions also remove
any listed ancestor that would cover the allowed domain (with a warning;
siblings of the allowed domain become unblocked too unless listed
separately).

Rule priorities follow AdGuard: an @@ exception with $important beats a
blocking rule with $important, which beats a plain @@ exception, which
beats a plain blocking rule. $badfilter disables exactly the rule it
names (same @@ marker, domain and other modifiers), nothing broader.
--allow is the operator's own override and beats everything in the
lists, including $important rules and the internal seed list below.

Seed list: SEED_DOMAINS (kept in sync with kSeed in src/main.cpp) is
always merged into the build as plain blocking entries, so an uploaded
list keeps the built-in coverage and --allow / @@ can remove seed
entries (and their subdomains) from the result. Seed-only entries are
capped last: under --max, domains from your sources win the slots. The
firmware carries its own copy of the seed only until the first upload;
once a blocklist is loaded, the uploaded list (with your --allow
removals) governs.

Wildcards: "*.example.com" means subdomains only, which this suffix
format cannot express without also blocking the apex "example.com".
Wildcard rules are therefore skipped and counted in the report (never
silently widened to the apex), and --allow "*.example.com" is refused.

IDN: Unicode domains are converted with Python's "idna" codec, which is
IDNA2003. In particular ß maps to "ss" (strasse.de), it does NOT become
the IDNA2008 punycode xn--strae-oqa.de; a domain already written in
punycode (xn--...) is kept as-is. Invalid IDN is skipped/refused with a
clear message, never repaired into a different domain.

The firmware accepts at most 72000 domains (BLOCKLIST_MAX_DOMAINS); a
bigger flash chip does not raise that limit. Any source that fails to
download/read aborts the build without writing output.

Source fetching is deliberately strict: remote sources must be
https:// (plain http:// and every other scheme are refused, and a
redirect that downgrades https -> http is refused too), each source
is capped (--max-source-bytes, default 32 MiB) and so is the total
across sources (--max-total-bytes, default 64 MiB), and downloads
time out (--timeout, default 60 s). Local files are subject to the
same size caps. A list that trips any of these aborts the build;
raise the cap explicitly if you really mean to use a bigger list.
"""
import argparse
import ipaddress
import os
import re
import struct
import sys
import tempfile
import unicodedata
import urllib.parse
import urllib.request
import zlib
from collections import namedtuple

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1
MAX_DOMAINS_LIMIT = 72000  # firmware BLOCKLIST_MAX_DOMAINS (src/config.h)
# Fetch guards (see module docstring): a real list is ~1-2 MB (OISD
# small); these caps leave generous headroom while refusing a runaway
# or hostile source instead of buffering it whole.
MAX_SOURCE_BYTES = 32 * 1024 * 1024   # per source (file or download)
MAX_TOTAL_BYTES = 64 * 1024 * 1024    # across all sources
DOWNLOAD_TIMEOUT = 60                 # seconds, per download
MAX_REDIRECTS = 5
LABEL_RE = re.compile(r"^[a-z0-9_-]+$")

# Options that do not restrict *which* DNS queries a ||domain^ rule blocks.
# Anything else ($dnstype, $client, $domain, $third-party, $script, ...)
# narrows the rule in a way DNS cannot honor, so the rule is skipped
# instead of being applied unconditionally. Unknown options are treated
# as restrictive too: we cannot prove they are harmless.
UNRESTRICTIVE_OPTIONS = {"important", "all"}
# $badfilter disables exactly the rule it names (AdGuard: the disabled
# rule's text must match the $badfilter rule without $badfilter), so
# ||d^$badfilter disables ||d^ but not ||d^$important, and
# @@||d^$badfilter disables the @@ exception instead of allowing d.
BADFILTER = "badfilter"

# Priority tiers, highest wins (AdGuard $important semantics, plus the
# operator's --allow above everything a list can say):
TIER_BLOCK = 1            # ||d^ and seed entries
TIER_ALLOW = 2            # @@||d^
TIER_BLOCK_IMPORTANT = 3  # ||d^$important
TIER_ALLOW_IMPORTANT = 4  # @@||d^$important
TIER_CLI_ALLOW = 5        # --allow d

# Internal seed list, merged into every build as plain blocking entries
# (see module docstring). Keep in sync with kSeed in src/main.cpp.
SEED_DOMAINS = (
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "google-analytics.com", "googletagmanager.com", "adservice.google.com",
    "connect.facebook.net", "ads.facebook.com", "an.facebook.com",
    "ads.twitter.com", "analytics.twitter.com", "ads.linkedin.com",
    "amazon-adsystem.com", "adsystem.amazon.com", "scorecardresearch.com",
    "quantserve.com", "outbrain.com", "taboola.com",
    "criteo.com", "criteo.net", "adnxs.com",
    "rubiconproject.com", "pubmatic.com", "openx.net",
    "smartadserver.com", "adform.net", "advertising.com",
    "moatads.com", "adsrvr.org", "casalemedia.com",
    "yieldmo.com", "teads.tv", "spotxchange.com",
    "serving-sys.com", "fls.doubleclick.net", "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com", "www.googleadservices.com",
    "partner.googleadservices.com",
    "app-measurement.com", "firebase-settings.crashlytics.com",
    "settings.crashlytics.com", "e.crashlytics.com",
    "hotjar.com", "fullstory.com",
    "mixpanel.com", "segment.io", "amplitude.com",
    "branch.io", "appsflyer.com", "adjust.com",
    "kochava.com", "onesignal.com", "pushwoosh.com",
    "clarity.ms", "bat.bing.com", "ads.microsoft.com",
    "adservice.microsoft.com", "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "samsungads.com", "smetrics.samsung.com", "ads.samsung.com",
    "lgsmartad.com", "lgappstv.com", "robonet.lge.com",
    "tracking.intl.miui.com", "data.mistat.xiaomi.com", "ads.tiktok.com",
    "analytics.tiktok.com", "log.tiktokv.com",
    "ads.pinterest.com", "ct.pinterest.com", "ads.reddit.com",
    "events.reddit.com", "ads.snapchat.com", "tr.snapchat.com",
)

SEED_DOMAIN_SET = frozenset(SEED_DOMAINS)

# One blocking or exception rule. all_flag records a literal $all so
# $badfilter can match the exact rule text; it does not change priority.
Rule = namedtuple("Rule", ["domain", "important", "all_flag"],
                  defaults=[False, False])
# A $badfilter rule naming the Rule it disables (exception=True for @@).
Badfilter = namedtuple("Badfilter",
                       ["domain", "exception", "important", "all_flag"],
                       defaults=[False, False, False])
LineResult = namedtuple("LineResult",
                        ["blocks", "allows", "skips", "badfilters"],
                        defaults=[(), (), (), ()])
# blocks/allows: list[Rule]; badfilters: list[Badfilter];
# skips: list of reason strings, counted and reported by main().


def fnv1a64(text: str) -> int:
    h = FNV_OFFSET
    for b in text.encode("ascii"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


# IDNA label separators besides "." (ideographic/fullwidth/halfwidth dot).
_IDNA_DOTS = ".\u3002\uff0e\uff61"


def _valid_punycode_label(label: str) -> bool:
    """True if an xn-- label is canonical punycode for a real IDN label.

    Accepts IDNA2008 forms the IDNA2003 codec would not produce (e.g.
    xn--fa-hia, "faß"), rejects bogus ones (xn--a decodes to a control
    character, xn--abc- decodes to plain ASCII) instead of blocking a
    domain that cannot exist.
    """
    rest = label[4:]
    if not rest or rest.startswith("-") or rest.endswith("-"):
        return False
    try:
        decoded = rest.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return False
    if not decoded or decoded.isascii():
        return False
    if decoded.startswith("-") or decoded.endswith("-"):
        return False
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zs", "Zl", "Zp")
           or c in " _" for c in decoded):
        return False
    # Canonical form only: re-encoding must reproduce the label exactly.
    return decoded.encode("punycode").decode("ascii") == rest


def _normalize(raw: str):
    """Return (canonical domain, None) or (None, skip reason).

    Reasons: "wildcard" (a * anywhere: subdomains-only cannot be
    expressed without also covering the apex), "invalid-idn" (Unicode
    domain that is not valid IDN), "invalid-domain" (anything else).

    Lowercases and strips one trailing dot. Stricter than the firmware:
    no empty labels (".."), labels of 1..63 chars not starting/ending
    with "-", total <= 253 chars, non-numeric TLD (rejects bare IPs).
    ASCII underscores are accepted (_dmarc.example.com); an underscore
    inside a Unicode label is invalid IDN. Unicode labels go through
    Python's "idna" codec (IDNA2003: münchen.de -> xn--mnchen-3ya.de,
    straße.de -> strasse.de, ß -> ss, not IDNA2008 punycode).
    Characters IDNA2003 nameprep would silently delete (soft hyphen,
    ZWJ/ZWNJ, BOM, other format/control/space characters) are rejected
    as invalid IDN instead of being turned into a different domain.
    """
    d = raw.strip().lower()
    if "*" in d:
        return None, "wildcard"
    if d and d[-1] in _IDNA_DOTS:
        d = d[:-1]
    if not d:
        return None, "invalid-domain"
    bad = "invalid-idn" if not d.isascii() else "invalid-domain"
    raw_labels = re.split("[" + _IDNA_DOTS + "]", d)
    labels = []
    for label in raw_labels:
        if not label:
            return None, bad
        if label.isascii():
            if not 1 <= len(label) <= 63:
                return None, bad
            if label.startswith("-") or label.endswith("-"):
                return None, bad
            if not LABEL_RE.match(label):
                return None, bad
            if label.startswith("xn--") and not _valid_punycode_label(label):
                return None, "invalid-idn"
            labels.append(label)
            continue
        # Unicode (IDN) label: reject what the codec would mangle.
        if label.startswith("-") or label.endswith("-") or "_" in label:
            return None, "invalid-idn"
        if unicodedata.category(label[0]) in ("Mn", "Mc", "Me"):
            return None, "invalid-idn"  # label may not start with a mark
        if any(unicodedata.category(c) in ("Cc", "Cf", "Zs", "Zl", "Zp")
               for c in label):
            return None, "invalid-idn"
        try:
            encoded = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None, "invalid-idn"
        if (not 1 <= len(encoded) <= 63 or encoded.startswith("-")
                or encoded.endswith("-") or not LABEL_RE.match(encoded)):
            return None, "invalid-idn"
        labels.append(encoded)
    if len(labels) < 2:
        return None, bad
    d = ".".join(labels)
    if len(d) > 253:
        return None, bad
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit() or not any(c.isalpha() for c in tld):
        return None, bad
    if raw_labels[-1].isdigit():  # e.g. a Unicode-digit TLD, pre-punycode
        return None, bad
    if d in ("localhost", "localhost.localdomain"):
        return None, "invalid-domain"
    return d, None


def normalize(raw: str):
    """Return the canonical domain or None if `raw` is not valid.

    Wildcards are NOT valid here: "*.example.com" returns None rather
    than being widened to the apex "example.com" (see _normalize).
    """
    return _normalize(raw)[0]


def _parse_adguard_rule(body: str):
    """Parse the part after || (or @@||). Returns (domain, options, rest).

    `rest` is whatever followed the domain other than ^/$options (a path,
    a port, ...), which restricts the rule beyond DNS.
    """
    m = re.match(r"^([^/\^$|:]+)(.*)$", body, re.DOTALL)
    if not m:
        return None, [], body
    domain, tail = m.group(1), m.group(2)
    options = []
    if tail.startswith("^"):
        tail = tail[1:]
    if tail.startswith("$"):
        options = [o.strip().lower() for o in tail[1:].split(",") if o.strip()]
        tail = ""
    return domain, options, tail


def _options_verdict(options):
    """Return (verdict, important, all_flag).

    verdict is 'apply', 'badfilter', or 'restricted' (skip the rule).
    $important/$all do not restrict which queries match; $important
    only raises the rule's priority tier (see TIER_* constants).
    """
    names = []
    for opt in options:
        name = opt.split("=", 1)[0]
        if name.startswith("~"):
            return "restricted", False, False  # negated options narrow it
        names.append(name)
    if any(n not in UNRESTRICTIVE_OPTIONS and n != BADFILTER for n in names):
        return "restricted", False, False
    verdict = "badfilter" if BADFILTER in names else "apply"
    return verdict, "important" in names, "all" in names


def parse_line(line: str) -> LineResult:
    """Parse one line of hosts/AdGuard/plain format.

    Returns blocks/allows as Rule lists (allows are @@ exceptions, with
    their $important flag), badfilters naming the exact rule they
    disable, and skip reasons for rules DNS cannot honor (cosmetic,
    restricted options, wildcard, invalid domain/IDN). A wildcard such
    as *.example.com is always a counted "wildcard" skip: it must never
    be widened to the apex example.com.
    """
    blocks, allows, skips, badfilters = [], [], [], []
    line = line.strip()
    if not line or line.startswith(("!", "[")):
        return LineResult(blocks, allows, skips, badfilters)
    if "##" in line or "#@#" in line or "#$#" in line or "#?#" in line:
        return LineResult(blocks, allows, ["cosmetic"], badfilters)
    if line.startswith("#"):
        return LineResult(blocks, allows, skips, badfilters)  # comment

    is_exception = line.startswith("@@")
    body = line[2:] if is_exception else line
    if body.startswith("||"):
        domain, options, rest = _parse_adguard_rule(body[2:])
        if domain and "*" in domain:
            return LineResult(blocks, allows, ["wildcard"], badfilters)
        if rest:
            # Path/port/etc. after the domain: the rule only covers part
            # of the domain, which DNS cannot express.
            return LineResult(blocks, allows, ["restricted"], badfilters)
        verdict, important, all_flag = _options_verdict(options)
        if verdict == "restricted":
            return LineResult(blocks, allows, ["restricted-options"],
                              badfilters)
        d, reason = _normalize(domain) if domain else (None, "invalid-domain")
        if not d:
            return LineResult(blocks, allows, [reason], badfilters)
        if verdict == "badfilter":
            # Disables exactly the matching rule, @@ or not; it is not
            # itself an allow (@@||d^$badfilter re-enables blocking).
            badfilters.append(Badfilter(d, is_exception, important, all_flag))
        elif is_exception:
            allows.append(Rule(d, important, all_flag))
        else:
            blocks.append(Rule(d, important, all_flag))
        return LineResult(blocks, allows, skips, badfilters)
    if is_exception or body.startswith(("|", "/")):
        # @@|url, |url, /regex/ rules: not expressible at DNS level.
        return LineResult(blocks, allows, ["unsupported"], badfilters)

    parts = line.split()
    try:
        ipaddress.ip_address(parts[0])
        is_hosts = len(parts) >= 2
    except ValueError:
        is_hosts = False
    if is_hosts:
        # hosts format: 0.0.0.0 domain [aliases...] [# comment]
        for token in parts[1:]:
            if token.startswith("#"):
                break
            d, reason = _normalize(token)
            if d:
                blocks.append(Rule(d))
            else:
                skips.append(reason)
        return LineResult(blocks, allows, skips, badfilters)
    d, reason = _normalize(parts[0])
    if d:
        blocks.append(Rule(d))
    else:
        skips.append(reason)
    return LineResult(blocks, allows, skips, badfilters)


class SourceError(Exception):
    """A source refused by policy (scheme, redirect, size, timeout)."""


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that is not https:// (no downgrade).

    urllib happily follows https -> http, which would let a
    compromised/MITM'd first hop serve the list in clear text. The
    redirect count is capped tighter than urllib's default too.
    """
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urllib.parse.urlsplit(newurl).scheme.lower()
        if scheme != "https":
            raise SourceError(
                f"refusing redirect from {req.full_url} to {newurl}: "
                f"only https:// redirects are allowed "
                f"(no downgrade to {scheme or 'a relative URL'}://)")
        return super().redirect_request(req, fp, code, msg, headers,
                                        newurl)


def _https_opener():
    return urllib.request.build_opener(_HttpsOnlyRedirectHandler())


_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")


def _read_capped(stream, src, max_bytes, what="source"):
    """Read a stream fully, refusing more than max_bytes.

    Streams in chunks so an oversized/hostile body is rejected as
    soon as it crosses the cap, not after buffering it whole.
    """
    chunks, total = [], 0
    while True:
        chunk = stream.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SourceError(
                f"{what} {src} exceeds the {max_bytes}-byte cap "
                f"(already read {total} bytes); refusing it. Raise "
                f"--max-source-bytes/--max-total-bytes only if you "
                f"really mean to use a list this big.")
        chunks.append(chunk)
    return b"".join(chunks)


def read_source(src: str, max_bytes=MAX_SOURCE_BYTES,
                timeout=DOWNLOAD_TIMEOUT, opener=None) -> bytes:
    """Fetch one source as bytes. Any failure raises (fatal in main).

    Remote sources must be https:// — http:// and every other scheme
    are refused before any network access, redirects must stay on
    https://, and the body is capped at max_bytes (streamed, with a
    Content-Length pre-check). Local files obey the same cap.
    `opener` is injectable for tests.
    """
    if max_bytes <= 0:
        raise SourceError(f"max_bytes must be positive, got {max_bytes}")
    match = _SCHEME_RE.match(src)
    if match:
        scheme = match.group(1).lower()
        if scheme != "https":
            raise SourceError(
                f"refusing source {src}: only https:// URLs are "
                f"allowed, not {scheme}:// (a list fetched in clear "
                f"text can be swapped by anyone on the path; download "
                f"it yourself and pass the local file if you trust "
                f"that copy)")
        req = urllib.request.Request(
            src, headers={"User-Agent": "xoads-builder"})
        open_fn = opener.open if opener is not None else _https_opener().open
        with open_fn(req, timeout=timeout) as resp:
            # Belt and braces: the final URL after redirects must
            # still be https (the redirect handler already enforces
            # this; a custom opener might not).
            final_url = resp.geturl() if hasattr(resp, "geturl") else src
            if urllib.parse.urlsplit(final_url).scheme.lower() != "https":
                raise SourceError(
                    f"refusing source {src}: it ended up at "
                    f"{final_url}, which is not https://")
            declared = None
            headers = getattr(resp, "headers", None)
            if headers is not None:
                try:
                    declared = int(headers.get("Content-Length"))
                except (TypeError, ValueError):
                    declared = None
            if declared is not None and declared > max_bytes:
                raise SourceError(
                    f"source {src} declares Content-Length {declared}, "
                    f"over the {max_bytes}-byte cap; refusing it "
                    f"without downloading the body")
            return _read_capped(resp, src, max_bytes)
    with open(src, "rb") as fh:
        return _read_capped(fh, src, max_bytes, what="file")


def decode_lines(data: bytes):
    """Yield (line, bad_encoding_count) decoding strict UTF-8 per line.

    A line with invalid UTF-8 is dropped and counted, never repaired:
    silently dropping bytes could turn it into a different domain
    (b"exam\\xffple.com" must not become "example.com").
    """
    if data.startswith(b"\xef\xbb\xbf"):  # UTF-8 BOM
        data = data[3:]
    lines, bad = [], 0
    for raw in data.split(b"\n"):
        try:
            lines.append(raw.decode("utf-8").rstrip("\r"))
        except UnicodeDecodeError:
            bad += 1
    return lines, bad


def ancestors(domain: str):
    """Proper ancestors: ancestors("a.b.example.com") -> b.example.com, example.com."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def apply_allows(block_tiers: dict, allow_tiers: dict):
    """Resolve blocks vs allows by priority tier into a suffix entry set.

    block_tiers/allow_tiers map domain -> highest TIER_* for that domain.
    A block entry is dropped when a higher-tier allow is related to it
    (equal, ancestor or descendant), because keeping it would block a
    query the allow wins. Two refinements keep that from over-removing:

    * An allow covered by a higher-tier block (plain @@ under a
      $important block) never wins anywhere, so it neither drops
      ancestor entries nor counts as effective; it is reported in
      overridden_allows instead. That is also why "||example.com^ +
      ||ads.example.com^$important + @@||ads.example.com^" keeps
      example.com: the exception is already neutralized at ads.
    * A lower-tier allow above a block (plain @@example.com over
      ||ads.example.com^$important) drops the plain entries it beats
      but leaves the $important subdomain entry standing.

    Returns (kept, removed_below, removed_ancestors, overridden_allows):
    removed_below are entries at/below a winning allow,
    removed_ancestors is [(entry, allow), ...] for entries above a
    winning allow (siblings become unblocked: suffix format has no
    holes), overridden_allows is [(allow, covering_block), ...].
    """
    # Allows that actually win at their own domain, and those a
    # higher-tier covering block neutralizes completely.
    effective = {}
    overridden_allows = []
    for allow in sorted(allow_tiers):
        tier = allow_tiers[allow]
        covering = [(block_tiers[d], d)
                    for d in [allow] + ancestors(allow) if d in block_tiers]
        best_tier, best_block = max(
            covering, key=lambda t: (t[0], len(t[1]), t[1]),
            default=(0, None))
        if best_tier > tier:
            overridden_allows.append((allow, best_block))
        else:
            effective[allow] = tier
    # For each domain, the strongest effective allow strictly below it
    # (name tiebreak keeps warnings deterministic).
    best_below = {}
    for allow in sorted(effective):
        for anc in ancestors(allow):
            current = best_below.get(anc)
            if current is None or effective[allow] > current[0]:
                best_below[anc] = (effective[allow], allow)

    kept, removed_below, removed_ancestors = set(), set(), []
    for domain in sorted(block_tiers):
        tier = block_tiers[domain]
        if any(allow_tiers.get(d, 0) > tier
               for d in [domain] + ancestors(domain)):
            removed_below.add(domain)
        elif domain in best_below and best_below[domain][0] > tier:
            removed_ancestors.append((domain, best_below[domain][1]))
        else:
            kept.add(domain)
    return kept, removed_below, removed_ancestors, overridden_allows


def prune_covered(domains: set, seed_only=frozenset()) -> set:
    """Drop subdomains already covered by a listed parent (suffix match).

    Source domains are considered before seed-only ones: a source
    subdomain under a seed parent is kept alongside the seed parent, so
    if the cap later drops the seed entry the source entry the user
    actually listed is not lost with it. Seed subdomains under a source
    (or seed) parent are still pruned as redundant.
    """
    kept = set()
    ordered = sorted(domains,
                     key=lambda x: (x in seed_only, x.count("."), len(x), x))
    for d in ordered:
        if any(a in kept for a in ancestors(d)):
            continue
        kept.add(d)
    return kept


def cap_domains(domains: set, max_count: int, seed_only=frozenset()):
    """Deterministic cap: source domains before seed-only, then most
    general first, name as total tiebreak.

    The sort key is a total order (names are unique), so the result does
    not depend on source order or line order. Seed-only entries fill
    only the slots the sources leave free under --max.
    """
    ordered = sorted(domains,
                     key=lambda x: (x in seed_only, x.count("."), len(x), x))
    return ordered[:max_count], len(ordered) - min(len(ordered), max_count)


def build_payload(domains) -> bytes:
    hashes = sorted({fnv1a64(d) for d in domains})
    payload = b"".join(struct.pack("<Q", h) for h in hashes)
    header = b"DBLK1\x00\x00\x00" + struct.pack("<II", len(hashes),
                                                zlib.crc32(payload) & 0xFFFFFFFF)
    return header + payload


def write_atomic(path: str, data: bytes) -> None:
    """Write via a temp file in the same directory + os.replace.

    On any error the previous output (if any) is left untouched and no
    partial file or temp file remains.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".blocklist-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _report_skips(skip_counts) -> None:
    if skip_counts:
        detail = ", ".join(f"{k}={v}" for k, v in sorted(skip_counts.items()))
        print(f"Skipped rules DNS cannot honor: {detail}", file=sys.stderr)
    if skip_counts.get("wildcard"):
        print(f"warning: {skip_counts['wildcard']} wildcard rule(s) "
              f"skipped (e.g. *.example.com): subdomains-only cannot be "
              f"expressed in this suffix format without also covering "
              f"the apex, so they were ignored, NOT widened to the apex.",
              file=sys.stderr)
    if skip_counts.get("invalid-idn"):
        print(f"warning: {skip_counts['invalid-idn']} invalid IDN "
              f"domain(s) skipped; they were not converted or repaired "
              f"into a different domain.", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sources", nargs="+", help="list URLs or local files")
    ap.add_argument("-o", "--output", default="blocklist.bin")
    ap.add_argument("--max", type=int, default=MAX_DOMAINS_LIMIT,
                    help=f"cap domains, 1..{MAX_DOMAINS_LIMIT} (firmware limit "
                         f"BLOCKLIST_MAX_DOMAINS; bigger flash does not raise it)")
    ap.add_argument("--allow", action="append", default=[], metavar="DOMAIN",
                    help="exclude DOMAIN and its subdomains, including "
                         "internal seed entries and $important rules; "
                         "repeatable. Wildcards are refused: the suffix "
                         "format cannot express subdomains-only")
    ap.add_argument("--max-source-bytes", type=int,
                    default=MAX_SOURCE_BYTES, metavar="N",
                    help=f"refuse any single source (URL or file) "
                         f"bigger than N bytes (default "
                         f"{MAX_SOURCE_BYTES})")
    ap.add_argument("--max-total-bytes", type=int,
                    default=MAX_TOTAL_BYTES, metavar="N",
                    help=f"refuse sources totalling more than N bytes "
                         f"(default {MAX_TOTAL_BYTES})")
    ap.add_argument("--timeout", type=float, default=DOWNLOAD_TIMEOUT,
                    metavar="SECONDS",
                    help=f"per-download timeout for https sources "
                         f"(default {DOWNLOAD_TIMEOUT})")
    args = ap.parse_args(argv)

    if args.max_source_bytes <= 0 or args.max_total_bytes <= 0:
        print("error: --max-source-bytes and --max-total-bytes must "
              "be positive", file=sys.stderr)
        return 2
    if not 0 < args.timeout <= 600:
        print(f"error: --timeout must be in (0, 600] seconds, got "
              f"{args.timeout}", file=sys.stderr)
        return 2

    if not 1 <= args.max <= MAX_DOMAINS_LIMIT:
        print(f"error: --max must be between 1 and {MAX_DOMAINS_LIMIT} "
              f"(firmware BLOCKLIST_MAX_DOMAINS; a bigger flash chip does "
              f"not raise this limit), got {args.max}", file=sys.stderr)
        return 2
    cli_allows = set()
    for raw in args.allow:
        d, reason = _normalize(raw)
        if not d:
            if reason == "wildcard":
                print(f"error: --allow {raw!r} is a wildcard; refusing it "
                      f"because this suffix format cannot express "
                      f"subdomains-only without also allowing the apex. "
                      f"Allow the apex domain itself if that is what you "
                      f"mean.", file=sys.stderr)
            elif reason == "invalid-idn":
                print(f"error: --allow {raw!r} is not a valid IDN domain; "
                      f"refusing to guess or convert it into a different "
                      f"domain.", file=sys.stderr)
            else:
                print(f"error: --allow {raw!r} is not a valid domain; "
                      f"refusing to guess (typo?)", file=sys.stderr)
            return 2
        cli_allows.add(d)

    source_blocks = set()   # set[Rule] from the sources
    allow_rules = set()     # set[Rule] @@ exceptions from the sources
    badfilters = set()      # set[Badfilter]
    skip_counts = {}
    total_bytes = 0
    for src in args.sources:
        # The per-source cap shrinks to whatever total budget is left,
        # so the total cap is enforced while streaming, not after.
        budget = min(args.max_source_bytes,
                     args.max_total_bytes - total_bytes)
        if budget <= 0:
            print(f"error: sources already total {total_bytes} bytes, "
                  f"at/over the --max-total-bytes cap "
                  f"({args.max_total_bytes}); refusing {src} and "
                  f"aborting, no output written.", file=sys.stderr)
            return 1
        try:
            data = read_source(src, max_bytes=budget,
                               timeout=args.timeout)
        except Exception as exc:  # noqa: BLE001 - any failure is fatal
            note = ""
            if budget < args.max_source_bytes:
                note = (f" (the binding cap was the remaining "
                        f"--max-total-bytes budget: {budget} of "
                        f"{args.max_total_bytes} bytes left after "
                        f"{total_bytes} bytes of earlier sources)")
            print(f"error: failed to read source {src}: {exc}{note}\n"
                  f"Aborting; no output written.", file=sys.stderr)
            return 1
        total_bytes += len(data)
        lines, bad_encoding = decode_lines(data)
        if bad_encoding:
            skip_counts["bad-encoding"] = skip_counts.get("bad-encoding", 0) + bad_encoding
        found = 0
        for line in lines:
            result = parse_line(line)
            source_blocks.update(result.blocks)
            allow_rules.update(result.allows)
            badfilters.update(result.badfilters)
            found += (len(result.blocks) + len(result.allows)
                      + len(result.badfilters))
            for reason in result.skips:
                skip_counts[reason] = skip_counts.get(reason, 0) + 1
        print(f"{src}: {found} domains/exceptions "
              f"(running total {len(source_blocks)} block rules, "
              f"{len(allow_rules)} exception rules, "
              f"{len(badfilters)} $badfilter rules)")
        if found == 0:
            _report_skips(skip_counts)
            print(f"error: source {src} yielded no domains at all "
                  f"(empty or wrong format?); aborting, no output written.",
                  file=sys.stderr)
            return 1

    _report_skips(skip_counts)

    # Internal seed list: plain blocking rules merged into every build,
    # so --allow/@@/$badfilter can remove seed entries from the result.
    seed_blocks = {Rule(d) for d in SEED_DOMAINS}

    # $badfilter disables exactly the rule it names, in the sources or
    # the seed; a $badfilter naming no present rule changes nothing.
    badfilter_applied = 0
    for bf in sorted(badfilters):
        target = Rule(bf.domain, bf.important, bf.all_flag)
        pools = (allow_rules,) if bf.exception else (source_blocks, seed_blocks)
        if any(target in pool for pool in pools):
            badfilter_applied += 1
            for pool in pools:
                pool.discard(target)
    if badfilters:
        print(f"$badfilter: disabled {badfilter_applied} matching rule(s), "
              f"{len(badfilters) - badfilter_applied} matched no rule.")

    block_tiers = {}
    for rule in source_blocks | seed_blocks:
        tier = TIER_BLOCK_IMPORTANT if rule.important else TIER_BLOCK
        block_tiers[rule.domain] = max(tier, block_tiers.get(rule.domain, 0))
    allow_tiers = {}
    for rule in allow_rules:
        tier = TIER_ALLOW_IMPORTANT if rule.important else TIER_ALLOW
        allow_tiers[rule.domain] = max(tier, allow_tiers.get(rule.domain, 0))
    for d in cli_allows:  # the operator's override beats every list rule
        allow_tiers[d] = TIER_CLI_ALLOW

    kept, removed_below, removed_ancestors, overridden = apply_allows(
        block_tiers, allow_tiers)
    if removed_below:
        print(f"Excluded {len(removed_below)} entries at/below an allowed domain.")
    for entry, allow in removed_ancestors[:20]:
        print(f"warning: removed {entry} because it would also block the "
              f"allowed {allow} (suffix match has no exceptions); other "
              f"subdomains of {entry} are now unblocked unless listed "
              f"separately.", file=sys.stderr)
    if len(removed_ancestors) > 20:
        print(f"warning: ... and {len(removed_ancestors) - 20} more ancestor "
              f"entries removed for allowed domains.", file=sys.stderr)
    for allow, block in overridden[:20]:
        print(f"warning: exception {allow} is overridden by the "
              f"$important blocking rule {block} and has no effect; use "
              f"@@||{allow}^$important or --allow {allow} to unblock it.",
              file=sys.stderr)
    if len(overridden) > 20:
        print(f"warning: ... and {len(overridden) - 20} more exceptions "
              f"overridden by $important blocking rules.", file=sys.stderr)

    seed_removed = sorted(set(SEED_DOMAINS) - kept)
    print(f"Internal seed list: {len(SEED_DOMAINS)} domains merged in, "
          f"{len(seed_removed)} removed by exclusions "
          f"(--allow/@@/$badfilter).")
    if seed_removed:
        shown = ", ".join(seed_removed[:20])
        more = (f", and {len(seed_removed) - 20} more"
                if len(seed_removed) > 20 else "")
        print(f"Seed entries removed: {shown}{more}.")
    cli_seed_removed = sorted(
        d for d in seed_removed
        if any(d == a or a in ancestors(d) or d in ancestors(a)
               for a in cli_allows))
    if cli_seed_removed:
        print("note: --allow removed the seed entries above from this "
              "file; once uploaded, this list governs and the firmware "
              "seed fallback no longer applies.")

    source_domains = {rule.domain for rule in source_blocks}
    seed_only = {d for d in kept
                 if d in SEED_DOMAIN_SET and d not in source_domains}
    pruned = prune_covered(kept, seed_only)
    if len(pruned) < len(kept):
        print(f"Pruned {len(kept) - len(pruned)} subdomains already covered "
              f"by a parent entry.")
    domains, dropped = cap_domains(pruned, args.max, seed_only)
    if dropped:
        seed_dropped = len([d for d in pruned if d in seed_only]) - len(
            [d for d in domains if d in seed_only])
        print(f"Capping at {args.max}: keeping source domains first, then "
              f"the most general domains, dropping {dropped} "
              f"({seed_dropped} of them seed-only). Prefer a smaller "
              f"curated list (e.g. OISD small).")
    if not domains:
        print("error: no domains left after exclusions; refusing to write "
              "an empty list (previous output untouched).", file=sys.stderr)
        return 1

    data = build_payload(domains)
    try:
        write_atomic(args.output, data)
    except OSError as exc:
        print(f"error: could not write {args.output}: {exc} "
              f"(previous output untouched)", file=sys.stderr)
        return 1
    count = struct.unpack("<I", data[8:12])[0]
    print(f"Wrote {args.output}: {count} domains, {len(data)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
