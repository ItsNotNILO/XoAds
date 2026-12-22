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

The firmware accepts at most 75000 domains (BLOCKLIST_MAX_DOMAINS); a
bigger flash chip does not raise that limit. Any source that fails to
download/read aborts the build without writing output.
"""
import argparse
import ipaddress
import os
import re
import struct
import sys
import tempfile
import urllib.request
import zlib
from collections import namedtuple

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1
MAX_DOMAINS_LIMIT = 75000  # firmware BLOCKLIST_MAX_DOMAINS (src/config.h)
LABEL_RE = re.compile(r"^[a-z0-9_-]+$")

# Options that do not restrict *which* DNS queries a ||domain^ rule blocks.
# Anything else ($dnstype, $client, $domain, $third-party, $script, ...)
# narrows the rule in a way DNS cannot honor, so the rule is skipped
# instead of being applied unconditionally. Unknown options are treated
# as restrictive too: we cannot prove they are harmless.
UNRESTRICTIVE_OPTIONS = {"important", "all"}
# $badfilter disables the matching rule, i.e. it un-blocks the domain.
BADFILTER = "badfilter"

LineResult = namedtuple("LineResult", ["blocks", "allows", "skips"])
# skips: list of reason strings, counted and reported by main().


def fnv1a64(text: str) -> int:
    h = FNV_OFFSET
    for b in text.encode("ascii"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def normalize(raw: str):
    """Return the canonical domain or None if `raw` is not a valid domain.

    Compatible with the firmware's normalizeDomain (lowercase, trailing
    dot, leading "*.", underscores accepted), plus stricter checks a
    blocklist entry should pass: no empty labels (".."), labels of
    1..63 chars not starting/ending with "-", total <= 253 chars, and a
    non-numeric TLD (rejects bare IPs). Punycode labels (xn--) are fine;
    raw Unicode IDN labels are converted to punycode.
    """
    d = raw.strip().lower()
    if d.startswith("*."):
        d = d[2:]
    if d.endswith("."):
        d = d[:-1]
    if not d or len(d) > 253:
        return None
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        if len(d) > 253:
            return None
    labels = d.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not 1 <= len(label) <= 63:
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
        if not LABEL_RE.match(label):
            return None
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit() or not any(c.isalpha() for c in tld):
        return None
    if d in ("localhost", "localhost.localdomain"):
        return None
    return d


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
    """'apply', 'allow' ($badfilter), or 'restricted' (skip the rule)."""
    names = []
    for opt in options:
        name = opt.split("=", 1)[0]
        if name.startswith("~"):
            return "restricted"  # negated options always narrow the rule
        names.append(name)
    if any(n not in UNRESTRICTIVE_OPTIONS and n != BADFILTER for n in names):
        return "restricted"
    return "allow" if BADFILTER in names else "apply"


def parse_line(line: str) -> LineResult:
    """Parse one line of hosts/AdGuard/plain format.

    Returns blocks (domains to block), allows (@@ exceptions and
    $badfilter rules: domains that must NOT be blocked) and skip reasons
    for rules DNS cannot honor (cosmetic, restricted options, invalid).
    """
    blocks, allows, skips = [], [], []
    line = line.strip()
    if not line or line.startswith(("!", "[")):
        return LineResult(blocks, allows, skips)
    if "##" in line or "#@#" in line or "#$#" in line or "#?#" in line:
        return LineResult(blocks, allows, ["cosmetic"])
    if line.startswith("#"):
        return LineResult(blocks, allows, skips)  # comment

    is_exception = line.startswith("@@")
    body = line[2:] if is_exception else line
    if body.startswith("||"):
        domain, options, rest = _parse_adguard_rule(body[2:])
        if rest:
            # Path/port/etc. after the domain: the rule only covers part
            # of the domain, which DNS cannot express.
            return LineResult(blocks, allows, ["restricted"])
        verdict = _options_verdict(options)
        if verdict == "restricted":
            return LineResult(blocks, allows, ["restricted-options"])
        d = normalize(domain) if domain else None
        if not d:
            return LineResult(blocks, allows, ["invalid-domain"])
        if is_exception:
            # @@||d^ un-blocks; @@||d^$badfilter would disable that
            # exception, which we cannot model -> skip it, do not allow.
            if verdict == "allow":
                return LineResult(blocks, allows, ["restricted-options"])
            allows.append(d)
        elif verdict == "allow":
            allows.append(d)  # ||d^$badfilter
        else:
            blocks.append(d)
        return LineResult(blocks, allows, skips)
    if is_exception or body.startswith(("|", "/")):
        # @@|url, |url, /regex/ rules: not expressible at DNS level.
        return LineResult(blocks, allows, ["unsupported"])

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
            d = normalize(token)
            if d:
                blocks.append(d)
            else:
                skips.append("invalid-domain")
        return LineResult(blocks, allows, skips)
    d = normalize(parts[0])
    if d:
        blocks.append(d)
    else:
        skips.append("invalid-domain")
    return LineResult(blocks, allows, skips)


def read_source(src: str) -> bytes:
    """Fetch one source as bytes. Any failure raises (fatal in main)."""
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": "xoads-builder"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read()
    with open(src, "rb") as fh:
        return fh.read()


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


def apply_allows(blocks: set, allows: set):
    """Remove from `blocks` everything an allow covers, and vice versa.

    An allowed domain must not be blocked, so we drop (a) entries equal
    to or below an allow, and (b) entries above an allow, whose suffix
    match would still block it. Returns (kept, removed_below,
    removed_ancestors) where removed_ancestors is [(entry, allow), ...].
    """
    removed_below = {d for d in blocks
                     if d in allows or any(a in allows for a in ancestors(d))}
    kept = blocks - removed_below
    removed_ancestors = []
    for allow in sorted(allows):
        for anc in ancestors(allow):
            if anc in kept:
                kept.discard(anc)
                removed_ancestors.append((anc, allow))
    return kept, removed_below, removed_ancestors


def prune_covered(domains: set) -> set:
    """Drop subdomains already covered by a listed parent (suffix match)."""
    kept = set()
    for d in sorted(domains, key=lambda x: (x.count("."), len(x), x)):
        if any(a in kept for a in ancestors(d)):
            continue
        kept.add(d)
    return kept


def cap_domains(domains: set, max_count: int):
    """Deterministic cap: most general first, name as total tiebreak.

    The sort key is a total order (names are unique), so the result does
    not depend on source order or line order.
    """
    ordered = sorted(domains, key=lambda x: (x.count("."), len(x), x))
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sources", nargs="+", help="list URLs or local files")
    ap.add_argument("-o", "--output", default="blocklist.bin")
    ap.add_argument("--max", type=int, default=MAX_DOMAINS_LIMIT,
                    help=f"cap domains, 1..{MAX_DOMAINS_LIMIT} (firmware limit "
                         f"BLOCKLIST_MAX_DOMAINS; bigger flash does not raise it)")
    ap.add_argument("--allow", action="append", default=[], metavar="DOMAIN",
                    help="exclude DOMAIN and its subdomains; repeatable")
    args = ap.parse_args(argv)

    if not 1 <= args.max <= MAX_DOMAINS_LIMIT:
        print(f"error: --max must be between 1 and {MAX_DOMAINS_LIMIT} "
              f"(firmware BLOCKLIST_MAX_DOMAINS; a bigger flash chip does "
              f"not raise this limit), got {args.max}", file=sys.stderr)
        return 2
    allows = set()
    for raw in args.allow:
        d = normalize(raw)
        if not d:
            print(f"error: --allow {raw!r} is not a valid domain; "
                  f"refusing to guess (typo?)", file=sys.stderr)
            return 2
        allows.add(d)

    blocks = set()
    skip_counts = {}
    for src in args.sources:
        try:
            data = read_source(src)
        except Exception as exc:  # noqa: BLE001 - any failure is fatal
            print(f"error: failed to read source {src}: {exc}\n"
                  f"Aborting; no output written.", file=sys.stderr)
            return 1
        lines, bad_encoding = decode_lines(data)
        if bad_encoding:
            skip_counts["bad-encoding"] = skip_counts.get("bad-encoding", 0) + bad_encoding
        found = 0
        for line in lines:
            result = parse_line(line)
            blocks.update(result.blocks)
            allows.update(result.allows)
            found += len(result.blocks) + len(result.allows)
            for reason in result.skips:
                skip_counts[reason] = skip_counts.get(reason, 0) + 1
        print(f"{src}: {found} domains/exceptions "
              f"(running total {len(blocks)} block, {len(allows)} allow)")
        if found == 0:
            print(f"error: source {src} yielded no domains at all "
                  f"(empty or wrong format?); aborting, no output written.",
                  file=sys.stderr)
            return 1

    if skip_counts:
        detail = ", ".join(f"{k}={v}" for k, v in sorted(skip_counts.items()))
        print(f"Skipped rules DNS cannot honor: {detail}", file=sys.stderr)

    blocks, removed_below, removed_ancestors = apply_allows(blocks, allows)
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

    pruned = prune_covered(blocks)
    if len(pruned) < len(blocks):
        print(f"Pruned {len(blocks) - len(pruned)} subdomains already covered "
              f"by a parent entry.")
    domains, dropped = cap_domains(pruned, args.max)
    if dropped:
        print(f"Capping at {args.max}: keeping the most general domains, "
              f"dropping {dropped}. Prefer a smaller curated list "
              f"(e.g. OISD small).")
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
