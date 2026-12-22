#!/usr/bin/env python3
"""Regenerate the gzipped admin panel embedded in src/webui.h.

Source of truth is the readable kIndexHtml raw string in src/webui.h;
this script compresses it (gzip level 9, mtime=0 so the output is
byte-for-byte reproducible) and rewrites the generated block between
the BEGIN/END GENERATED markers in the same file:

    static const uint8_t kIndexHtmlGz[] PROGMEM = { ... };
    static constexpr size_t kIndexHtmlGzLen = sizeof(kIndexHtmlGz);
    static constexpr size_t kIndexHtmlPlainLen = <bytes>;

Serving (src/main.cpp, panel route): send the array as-is with a
Content-Encoding: gzip header; every real browser decompresses it.
The setup page (kSetupHtml) is deliberately NOT gzipped: it carries
%NETS%/%APLEFT% placeholders substituted at runtime, so a static
gzip stream cannot contain them.

Usage:
    python3 tools/gzip_webui.py           # regenerate src/webui.h
    python3 tools/gzip_webui.py --check   # fail if the block is stale

Run this after every edit to kIndexHtml. --check also verifies that
gunzip(kIndexHtmlGz) reproduces kIndexHtml byte for byte.
"""
import gzip
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEBUI = ROOT / "src" / "webui.h"

BEGIN = "// BEGIN GENERATED kIndexHtmlGz (tools/gzip_webui.py) -- do not edit by hand"
END = "// END GENERATED kIndexHtmlGz"


def extract_panel(source: str) -> bytes:
    m = re.search(r'kIndexHtml\[\] PROGMEM = R"HTML\((.*?)\)HTML";',
                  source, re.S)
    if not m:
        raise SystemExit("gzip_webui: kIndexHtml raw string not found in "
                         "src/webui.h")
    return m.group(1).encode("utf-8")


def render_block(plain: bytes, gz: bytes) -> str:
    lines = [
        BEGIN,
        f"// Panel HTML: {len(plain)} B plain -> {len(gz)} B gzip "
        f"(saves {len(plain) - len(gz)} B of flash).",
        "// Serve with: server.sendHeader(\"Content-Encoding\", \"gzip\");",
        "//             server.send_P(200, \"text/html\",",
        "//                           (const char*)kIndexHtmlGz,",
        "//                           kIndexHtmlGzLen);",
        "static const uint8_t kIndexHtmlGz[] PROGMEM = {",
    ]
    for i in range(0, len(gz), 16):
        lines.append("    " + ",".join(f"0x{b:02x}" for b in gz[i:i + 16])
                     + ",")
    lines += [
        "};",
        "static constexpr size_t kIndexHtmlGzLen = sizeof(kIndexHtmlGz);",
        f"static constexpr size_t kIndexHtmlPlainLen = {len(plain)};",
        END,
    ]
    return "\n".join(lines)


def splice(source: str, block: str) -> str:
    pattern = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END), re.S)
    if pattern.search(source):
        return pattern.sub(lambda _: block, source, count=1)
    # First run: insert right after the kIndexHtml definition.
    anchor = re.search(r'kIndexHtml\[\] PROGMEM = R"HTML\(.*?\)HTML";',
                       source, re.S)
    if not anchor:
        raise SystemExit("gzip_webui: cannot find insertion point")
    at = anchor.end()
    return source[:at] + "\n\n" + block + source[at:]


def main() -> int:
    check = "--check" in sys.argv[1:]
    source = WEBUI.read_text(encoding="utf-8")
    plain = extract_panel(source)
    gz = gzip.compress(plain, compresslevel=9, mtime=0)
    if gzip.decompress(gz) != plain:
        raise SystemExit("gzip_webui: round-trip mismatch (bug)")
    updated = splice(source, render_block(plain, gz))
    if check:
        if updated != source:
            print("gzip_webui: src/webui.h generated block is stale; "
                  "run: python3 tools/gzip_webui.py", file=sys.stderr)
            return 1
        print(f"gzip_webui: OK, panel {len(plain)} B -> {len(gz)} B gzip "
              f"(saves {len(plain) - len(gz)} B)")
        return 0
    if updated != source:
        WEBUI.write_text(updated, encoding="utf-8")
    print(f"gzip_webui: panel {len(plain)} B -> {len(gz)} B gzip "
          f"(saves {len(plain) - len(gz)} B); src/webui.h "
          f"{'updated' if updated != source else 'already up to date'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
