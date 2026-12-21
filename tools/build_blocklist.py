#!/usr/bin/env python3
"""Build a Xô Ads blocklist .bin from hosts / AdGuard / plain-domain lists.

Examples:
  # Recommended starter list (OISD small, ~69k domains, fits 4 MB flash):
  python3 build_blocklist.py -o blocklist.bin https://small.oisd.nl/

  # Local files work too:
  python3 build_blocklist.py -o blocklist.bin mylist.txt hosts.txt

Then host blocklist.bin anywhere the ESP32 can GET it (GitHub raw, a NAS,
any static host) and paste the URL in the web UI, or serve it once with
`python3 -m http.server` on your PC. The firmware validates magic, count,
CRC32 and sort order before activating, and keeps the previous list on
any failure (A/B slots).

Format: 16-byte header (magic DBLK1, u32le count, u32le crc32) followed by
sorted u64le FNV-1a hashes of normalized domains. Suffix semantics are
applied on-device, so "doubleclick.net" also blocks "ad.doubleclick.net".
"""
import argparse
import re
import struct
import sys
import urllib.request
import zlib

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]+\.)+[a-z]{2,}$")


def fnv1a64(text: str) -> int:
    h = FNV_OFFSET
    for b in text.encode():
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def normalize(raw: str):
    d = raw.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if not DOMAIN_RE.match(d):
        return None
    if d in ("localhost", "localhost.localdomain"):
        return None
    return d


def parse_line(line: str):
    """Yield domains from one line of hosts/AdGuard/plain format."""
    line = line.strip()
    if not line or line.startswith(("!", "#", "[")):
        return
    if line.startswith("@@"):  # AdGuard allow rule: never block
        return
    if line.startswith("||"):  # ||domain^  or  ||domain^$options
        domain = re.split(r"[\^$/:]", line[2:], maxsplit=1)[0]
        d = normalize(domain)
        if d:
            yield d
        return
    if line.startswith("|") or "##" in line or "#@#" in line:
        return  # cosmetic / URL rules we cannot honor at DNS level
    parts = line.split()
    if len(parts) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0]):
        # hosts format: 0.0.0.0 domain [aliases...] [# comment]
        for token in parts[1:]:
            if token.startswith("#"):
                break
            d = normalize(token)
            if d:
                yield d
        return
    d = normalize(parts[0])
    if d:
        yield d


def read_source(src: str) -> str:
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": "xoads-builder"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8", "ignore")
    with open(src, encoding="utf-8", errors="ignore") as fh:
        return fh.read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sources", nargs="+", help="list URLs or local files, in priority order")
    ap.add_argument("-o", "--output", default="blocklist.bin")
    ap.add_argument("--max", type=int, default=75000,
                    help="cap domains so A/B files fit 4 MB flash (default 75000)")
    ap.add_argument("--allow", action="append", default=[],
                    help="domain (and subdomains) to exclude; repeatable")
    args = ap.parse_args()

    allow = [normalize(a) for a in args.allow]
    allow = [a for a in allow if a]
    domains = []
    seen = set()
    for src in args.sources:
        before = len(domains)
        try:
            text = read_source(src)
        except Exception as exc:  # noqa: BLE001 - report and continue with rest
            print(f"!! {src}: {exc}", file=sys.stderr)
            continue
        for line in text.splitlines():
            for d in parse_line(line):
                if d in seen:
                    continue
                if any(d == a or d.endswith("." + a) for a in allow):
                    continue
                seen.add(d)
                domains.append(d)
        print(f"{src}: +{len(domains) - before} new (total {len(domains)})")

    if not domains:
        print("No domains parsed; refusing to write an empty list.", file=sys.stderr)
        return 1
    # Suffix semantics make subdomains of a listed parent redundant.
    kept = set()
    for d in sorted(domains, key=lambda x: (x.count("."), len(x))):
        parts = d.split(".")
        if any(".".join(parts[i:]) in kept for i in range(1, len(parts) - 1)):
            continue
        kept.add(d)
    if len(kept) < len(domains):
        print(f"Pruned {len(domains) - len(kept)} subdomains already covered by a parent entry.")
    domains = sorted(kept, key=lambda x: (x.count("."), len(x)))
    if len(domains) > args.max:
        print(f"Capping at {args.max}: keeping the most general domains, dropping "
              f"{len(domains) - args.max}. Prefer a smaller curated list "
              f"(e.g. OISD small) or raise --max on 8 MB flash.")
        domains = domains[: args.max]

    hashes = sorted({fnv1a64(d) for d in domains})
    payload = b"".join(struct.pack("<Q", h) for h in hashes)
    header = b"DBLK1\x00\x00\x00" + struct.pack("<II", len(hashes), zlib.crc32(payload))
    with open(args.output, "wb") as fh:
        fh.write(header + payload)
    print(f"Wrote {args.output}: {len(hashes)} domains, {len(header) + len(payload)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
