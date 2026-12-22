#!/usr/bin/env python3
"""Tests for tools/build_blocklist.py (stdlib unittest, no network).

Run: python3 -m unittest discover -s tests -p 'test_*.py'
"""
import contextlib
import importlib.util
import io
import os
import struct
import tempfile
import unittest
import zlib
from unittest import mock

_TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "..", "tools", "build_blocklist.py")
_spec = importlib.util.spec_from_file_location("build_blocklist", _TOOL)
bb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bb)


def read_hashes(path):
    with open(path, "rb") as fh:
        data = fh.read()
    assert data[:8] == b"DBLK1\x00\x00\x00", data[:8]
    count, crc = struct.unpack("<II", data[8:16])
    payload = data[16:]
    assert len(payload) == count * 8
    assert zlib.crc32(payload) & 0xFFFFFFFF == crc
    hashes = [struct.unpack("<Q", payload[i:i + 8])[0]
              for i in range(0, len(payload), 8)]
    assert hashes == sorted(hashes) and len(set(hashes)) == len(hashes)
    return hashes


class ToolTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.out = os.path.join(self.dir, "blocklist.bin")

    def write_source(self, name, content):
        path = os.path.join(self.dir, name)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(content)
        return path

    def run_tool(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = bb.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def build(self, content, extra=()):
        src = self.write_source("list.txt", content)
        code, out, err = self.run_tool(["-o", self.out, *extra, src])
        self.assertEqual(code, 0, err)
        return read_hashes(self.out), out, err


class TestFnvAndFormat(ToolTestCase):
    def test_fnv_known_vector(self):
        # FNV-1a 64 of "doubleclick.net", same constants as src/dnsutil.h.
        # NOTE: 0x2f9e2c9d1b6a5f31 (seen in tests/host_test.cpp) is NOT the
        # FNV-1a64 of this string; the value below is.
        self.assertEqual(bb.fnv1a64("doubleclick.net"), 0xDC8C04CD127775CD)

    def test_header_crc_sorted(self):
        hashes, _, _ = self.build(
            "doubleclick.net\nexample.com\nads.example.org\n")
        # Source domains plus the internal seed list (pruned of the
        # seed subdomains already covered by seed parents).
        self.assertGreater(len(hashes), 3)
        for domain in ["doubleclick.net", "example.com", "ads.example.org",
                       "googlesyndication.com"]:  # seed-only entry
            self.assertIn(bb.fnv1a64(domain), hashes)
        # read_hashes already asserted magic/count/CRC/strict sort.


class TestNormalize(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(bb.normalize("Example.COM."), "example.com")
        # Wildcards are never widened to the apex (see TestWildcard).
        self.assertIsNone(bb.normalize("*.example.com"))
        self.assertEqual(bb.normalize("_dmarc.example.com"),
                         "_dmarc.example.com")  # firmware accepts _
        self.assertEqual(bb.normalize("xn--mnchen-3ya.de"),
                         "xn--mnchen-3ya.de")  # punycode accepted
        self.assertEqual(bb.normalize("münchen.de"), "xn--mnchen-3ya.de")

    def test_invalid(self):
        for bad in ["-example.com", "example-.com", "exam..ple.com",
                    ".example.com", "example.com..", "a" * 64 + ".com",
                    "1.2.3.4", "example.123", "localhost", "nodot",
                    "exam ple.com", "example.c", "", "*."]:
            self.assertIsNone(bb.normalize(bad), bad)
        too_long = ".".join(["a" * 63] * 4 + ["com"])  # 259 chars
        self.assertIsNone(bb.normalize(too_long))


class TestParseLine(unittest.TestCase):
    def test_adguard_forms(self):
        self.assertEqual(bb.parse_line("||ads.example.com^").blocks,
                         [bb.Rule("ads.example.com")])
        self.assertEqual(bb.parse_line("||ads.example.com^$important").blocks,
                         [bb.Rule("ads.example.com", important=True)])
        self.assertEqual(bb.parse_line("@@||good.example.com^").allows,
                         [bb.Rule("good.example.com")])
        self.assertEqual(
            bb.parse_line("@@||good.example.com^$important").allows,
            [bb.Rule("good.example.com", important=True)])
        # $badfilter names the exact rule it disables; it is not an allow.
        result = bb.parse_line("||good.example.com^$badfilter")
        self.assertEqual(result.allows, [])
        self.assertEqual(result.badfilters,
                         [bb.Badfilter("good.example.com")])
        result = bb.parse_line("@@||good.example.com^$important,badfilter")
        self.assertEqual(result.badfilters,
                         [bb.Badfilter("good.example.com", exception=True,
                                       important=True)])

    def test_restricted_options_skipped(self):
        for line in ["||a.example.com^$dnstype=A",
                     "||a.example.com^$client=192.168.1.5",
                     "||a.example.com^$third-party",
                     "||a.example.com^$domain=foo.com",
                     "||a.example.com^$script",
                     "||a.example.com/banner.js",
                     "||a.example.com:8080^",
                     "@@||a.example.com^$dnstype=A"]:
            result = bb.parse_line(line)
            self.assertEqual(result.blocks, [], line)
            self.assertEqual(result.allows, [], line)
            self.assertTrue(result.skips, line)

    def test_cosmetic_and_comments_skipped(self):
        for line in ["example.com##.ad", "example.com#@#.ad", "! comment",
                     "# comment", "[Adblock Plus 2.0]", "|http://x.example.com/"]:
            result = bb.parse_line(line)
            self.assertEqual(result.blocks, [], line)
            self.assertEqual(result.allows, [], line)

    def test_hosts_and_plain(self):
        self.assertEqual(
            bb.parse_line("0.0.0.0 ads.example.com tracker.example.com # x").blocks,
            [bb.Rule("ads.example.com"), bb.Rule("tracker.example.com")])
        self.assertEqual(bb.parse_line("::1 ip6-localhost").blocks, [])
        self.assertEqual(bb.parse_line("plain.example.com").blocks,
                         [bb.Rule("plain.example.com")])


class TestAllow(ToolTestCase):
    def test_allow_removes_ancestor_with_warning(self):
        # example.com in the list would suffix-block ads.example.com, so
        # allowing the subdomain must remove the parent entry.
        hashes, _, err = self.build(
            "example.com\ntracker.example.com\nother.org\n",
            extra=["--allow", "ads.example.com"])
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertNotIn(bb.fnv1a64("ads.example.com"), hashes)
        # Sibling listed separately stays blocked; unrelated stays too.
        self.assertIn(bb.fnv1a64("tracker.example.com"), hashes)
        self.assertIn(bb.fnv1a64("other.org"), hashes)
        self.assertIn("example.com", err)
        self.assertIn("ads.example.com", err)

    def test_allow_removes_domain_and_subdomains(self):
        hashes, _, _ = self.build(
            "example.com\nads.example.com\ndeep.ads.example.com\nother.org\n",
            extra=["--allow", "example.com"])
        for gone in ["example.com", "ads.example.com", "deep.ads.example.com"]:
            self.assertNotIn(bb.fnv1a64(gone), hashes)
        self.assertIn(bb.fnv1a64("other.org"), hashes)
        # The internal seed list is still merged in.
        self.assertIn(bb.fnv1a64("doubleclick.net"), hashes)

    def test_exception_and_badfilter_in_list(self):
        hashes, _, err = self.build(
            "||example.com^\n"
            "@@||good.example.com^\n"
            "||badfilter.example.org^\n"
            "||badfilter.example.org^$badfilter\n"
            "||keep.example.net^\n")
        # @@ exception forces removal of the covering example.com entry.
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertNotIn(bb.fnv1a64("badfilter.example.org"), hashes)
        self.assertIn(bb.fnv1a64("keep.example.net"), hashes)
        self.assertIn("good.example.com", err)

    def test_allow_typo_is_fatal(self):
        src = self.write_source("list.txt", "example.com\n")
        code, _, err = self.run_tool(
            ["-o", self.out, "--allow", "exam ple..com", src])
        self.assertNotEqual(code, 0)
        self.assertIn("--allow", err)
        self.assertFalse(os.path.exists(self.out))


class TestImportant(ToolTestCase):
    """AdGuard tiers: @@$important > ||$important > @@ > ||; --allow top."""

    def test_important_block_beats_plain_exception(self):
        hashes, _, err = self.build(
            "||example.com^$important\n@@||example.com^\n"
            "||keep.example.net^\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn("overridden by the $important", err)

    def test_plain_exception_beats_plain_block(self):
        hashes, _, _ = self.build(
            "||example.com^\n@@||example.com^\n||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn(bb.fnv1a64("keep.example.net"), hashes)

    def test_important_exception_beats_important_block(self):
        hashes, _, _ = self.build(
            "||example.com^$important\n@@||example.com^$important\n"
            "||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)

    def test_important_exception_descendant_removes_ancestor(self):
        hashes, _, err = self.build(
            "||example.com^\n@@||ads.example.com^$important\n"
            "||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn("ads.example.com", err)  # ancestor-removal warning

    def test_important_block_ancestor_beats_plain_exception_below(self):
        hashes, _, err = self.build(
            "||example.com^$important\n@@||ads.example.com^\n"
            "||keep.example.net^\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn("ads.example.com", err)
        self.assertIn("overridden by the $important", err)

    def test_plain_exception_ancestor_keeps_important_subdomain(self):
        hashes, _, _ = self.build(
            "||example.com^\n||ads.example.com^$important\n"
            "@@||example.com^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn(bb.fnv1a64("ads.example.com"), hashes)

    def test_neutralized_exception_does_not_drop_ancestor(self):
        # @@ads is already neutralized by ||ads^$important, so the plain
        # example.com entry can stay (ads stays blocked either way).
        hashes, _, err = self.build(
            "||example.com^\n||ads.example.com^$important\n"
            "@@||ads.example.com^\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn("overridden by the $important", err)

    def test_important_below_plain_exception_survives(self):
        hashes, _, _ = self.build(
            "||example.com^\n@@||ads.example.com^\n"
            "||deep.ads.example.com^$important\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn(bb.fnv1a64("deep.ads.example.com"), hashes)

    def test_cli_allow_beats_important_block(self):
        hashes, _, _ = self.build(
            "||example.com^$important\n||keep.example.net^\n",
            extra=["--allow", "example.com"])
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        hashes, _, _ = self.build(
            "||example.com^$important\n||keep.example.net^\n",
            extra=["--allow", "ads.example.com"])
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)


class TestBadfilter(ToolTestCase):
    """$badfilter disables exactly the rule it names, nothing broader."""

    def test_plain_badfilter_does_not_disable_important(self):
        hashes, out, _ = self.build(
            "||example.com^$important\n||example.com^$badfilter\n"
            "||keep.example.net^\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn("1 matched no rule", out)

    def test_important_badfilter_disables_important(self):
        hashes, _, _ = self.build(
            "||example.com^$important\n"
            "||example.com^$important,badfilter\n||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)

    def test_badfilter_disables_exception(self):
        hashes, _, _ = self.build(
            "||example.com^\n@@||example.com^\n"
            "@@||example.com^$badfilter\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)

    def test_badfilter_disables_important_exception(self):
        hashes, _, _ = self.build(
            "||example.com^$important\n@@||example.com^$important\n"
            "@@||example.com^$important,badfilter\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)

    def test_badfilter_matches_all_modifier_exactly(self):
        hashes, _, _ = self.build(
            "||example.com^$all\n||example.com^$badfilter\n"
            "||keep.example.net^\n")
        self.assertIn(bb.fnv1a64("example.com"), hashes)
        hashes, _, _ = self.build(
            "||example.com^$all\n||example.com^$all,badfilter\n"
            "||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)

    def test_badfilter_removes_only_the_named_variant(self):
        hashes, _, _ = self.build(
            "||example.com^\n||example.com^$important\n"
            "||example.com^$badfilter\n@@||example.com^\n")
        # Plain rule disabled, $important rule remains and wins.
        self.assertIn(bb.fnv1a64("example.com"), hashes)

    def test_badfilter_seed_entry_exactly(self):
        # Disables the seed doubleclick.net rule; the separate seed
        # subdomain entry fls.doubleclick.net is a different rule.
        hashes, _, _ = self.build(
            "||doubleclick.net^$badfilter\n||keep.example.net^\n")
        self.assertNotIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertIn(bb.fnv1a64("fls.doubleclick.net"), hashes)


class TestWildcard(ToolTestCase):
    """*.example.com must never become the apex example.com."""

    def test_parse_wildcard_forms_counted(self):
        for line in ["*.example.com", "||*.example.com^",
                     "@@||*.example.com^", "*example.com", "example.*",
                     "||*.example.com^$important"]:
            result = bb.parse_line(line)
            self.assertEqual(result.blocks, [], line)
            self.assertEqual(result.allows, [], line)
            self.assertEqual(result.skips, ["wildcard"], line)
        result = bb.parse_line("0.0.0.0 *.example.com ok.example.com")
        self.assertEqual(result.blocks, [bb.Rule("ok.example.com")])
        self.assertEqual(result.skips, ["wildcard"])

    def test_wildcard_build_does_not_block_apex(self):
        hashes, _, err = self.build(
            "*.example.com\n@@||*.wild.example.org^\nkeep.example.net\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertNotIn(bb.fnv1a64("wild.example.org"), hashes)
        self.assertIn(bb.fnv1a64("keep.example.net"), hashes)
        self.assertIn("wildcard=2", err)
        self.assertIn("NOT widened to the apex", err)

    def test_all_wildcard_source_reports_count_before_failing(self):
        src = self.write_source("wild.txt", "*.example.com\n*.example.org\n")
        code, _, err = self.run_tool(["-o", self.out, src])
        self.assertNotEqual(code, 0)
        self.assertIn("wildcard=2", err)
        self.assertFalse(os.path.exists(self.out))

    def test_allow_wildcard_is_refused(self):
        src = self.write_source("list.txt", "keep.example.net\n")
        code, _, err = self.run_tool(
            ["-o", self.out, "--allow", "*.example.com", src])
        self.assertNotEqual(code, 0)
        self.assertIn("wildcard", err)
        self.assertIn("apex", err)
        self.assertFalse(os.path.exists(self.out))


class TestSeedAllow(ToolTestCase):
    """Seed list is internal: merged in, and --allow/@@ remove it."""

    def test_seed_list_valid_and_merged(self):
        self.assertEqual(len(bb.SEED_DOMAINS), len(set(bb.SEED_DOMAINS)))
        for domain in bb.SEED_DOMAINS:
            self.assertEqual(bb.normalize(domain), domain)
        hashes, out, _ = self.build("keep.example.net\n")
        self.assertIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertIn(bb.fnv1a64("googlesyndication.com"), hashes)
        self.assertIn("Internal seed list:", out)

    def test_allow_removes_seed_and_subdomains(self):
        hashes, out, _ = self.build(
            "keep.example.net\n", extra=["--allow", "doubleclick.net"])
        self.assertNotIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertNotIn(bb.fnv1a64("fls.doubleclick.net"), hashes)
        self.assertIn(bb.fnv1a64("googlesyndication.com"), hashes)
        self.assertIn("Seed entries removed: doubleclick.net, "
                      "fls.doubleclick.net", out)
        self.assertIn("seed fallback no longer applies", out)

    def test_allow_seed_subdomain_removes_seed_ancestor(self):
        hashes, _, err = self.build(
            "keep.example.net\n",
            extra=["--allow", "fls.doubleclick.net"])
        self.assertNotIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertNotIn(bb.fnv1a64("fls.doubleclick.net"), hashes)
        self.assertIn("doubleclick.net", err)

    def test_plain_exception_removes_seed(self):
        hashes, _, _ = self.build(
            "@@||doubleclick.net^\nkeep.example.net\n")
        self.assertNotIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertNotIn(bb.fnv1a64("fls.doubleclick.net"), hashes)

    def test_important_readds_seed_but_cli_allow_still_wins(self):
        content = ("||doubleclick.net^$important\n"
                   "@@||doubleclick.net^\nkeep.example.net\n")
        hashes, _, _ = self.build(content)
        self.assertIn(bb.fnv1a64("doubleclick.net"), hashes)
        hashes, _, _ = self.build(
            content, extra=["--allow", "doubleclick.net"])
        self.assertNotIn(bb.fnv1a64("doubleclick.net"), hashes)
        self.assertNotIn(bb.fnv1a64("fls.doubleclick.net"), hashes)

    def test_source_subdomain_survives_seed_cap(self):
        # fls.doubleclick.net listed by the user must not be pruned
        # under the seed parent and then lost when the cap drops seed.
        hashes, _, _ = self.build(
            "fls.doubleclick.net\n", extra=["--max", "1"])
        self.assertEqual(hashes, [bb.fnv1a64("fls.doubleclick.net")])

    def test_seed_capped_last(self):
        hashes, out, _ = self.build(
            "keep.example.net\n", extra=["--max", "1"])
        self.assertEqual(hashes, [bb.fnv1a64("keep.example.net")])
        self.assertIn("seed-only", out)


class TestIdn(ToolTestCase):
    """Unicode IDN -> punycode via IDNA2003 codec; invalid is refused."""

    def test_normalize_unicode_to_punycode(self):
        self.assertEqual(bb.normalize("münchen.de"), "xn--mnchen-3ya.de")
        self.assertEqual(bb.normalize("bücher.de"), "xn--bcher-kva.de")
        # IDNA2003 (Python "idna" codec): ß -> ss, NOT IDNA2008 punycode.
        self.assertEqual(bb.normalize("straße.de"), "strasse.de")
        self.assertEqual(bb.normalize("faß.de"), "fass.de")
        self.assertEqual(bb.normalize("ß.de"), "ss.de")
        # Already-punycode IDNA2008 forms are kept as-is.
        self.assertEqual(bb.normalize("xn--fa-hia.de"), "xn--fa-hia.de")
        self.assertEqual(bb.normalize("💩.la"), "xn--ls8h.la")

    def test_normalize_invalid_idn(self):
        for bad in ["a\u200db.com", "\u200d.example.com", "-münchen.de",
                    "mün_chen.de", "é" * 64 + ".com", "xn--a.de",
                    "exam ple.münchen.de", "\u0301a.com", "example.١٢٣"]:
            domain, reason = bb._normalize(bad)
            self.assertIsNone(domain, bad)
            self.assertEqual(reason, "invalid-idn", bad)
        # The ZWJ case must not be repaired into ab.com.
        self.assertNotEqual(bb.normalize("a\u200db.com"), "ab.com")

    def test_build_and_allow_unicode(self):
        hashes, _, _ = self.build("münchen.de\nkeep.example.net\n")
        self.assertIn(bb.fnv1a64("xn--mnchen-3ya.de"), hashes)
        hashes, _, _ = self.build(
            "münchen.de\nkeep.example.net\n",
            extra=["--allow", "münchen.de"])
        self.assertNotIn(bb.fnv1a64("xn--mnchen-3ya.de"), hashes)
        self.assertIn(bb.fnv1a64("keep.example.net"), hashes)
        # ß in --allow follows the same IDNA2003 mapping (ß -> ss).
        hashes, _, _ = self.build(
            "strasse.de\nkeep.example.net\n",
            extra=["--allow", "straße.de"])
        self.assertNotIn(bb.fnv1a64("strasse.de"), hashes)

    def test_invalid_idn_skipped_counted_not_transformed(self):
        hashes, _, err = self.build("a\u200db.com\nkeep.example.net\n")
        self.assertNotIn(bb.fnv1a64("ab.com"), hashes)
        self.assertIn(bb.fnv1a64("keep.example.net"), hashes)
        self.assertIn("invalid-idn=1", err)
        self.assertIn("not converted", err)

    def test_allow_invalid_idn_is_fatal(self):
        src = self.write_source("list.txt", "keep.example.net\n")
        code, _, err = self.run_tool(
            ["-o", self.out, "--allow", "a\u200db.com", src])
        self.assertNotEqual(code, 0)
        self.assertIn("IDN", err)
        self.assertFalse(os.path.exists(self.out))


class TestMaxAndSources(ToolTestCase):
    def test_max_out_of_range_is_fatal(self):
        src = self.write_source("list.txt", "example.com\n")
        for bad in ["0", "-1", "75001", "100000"]:
            code, _, err = self.run_tool(["-o", self.out, "--max", bad, src])
            self.assertNotEqual(code, 0, bad)
            self.assertIn("72000", err)
            self.assertFalse(os.path.exists(self.out))

    def test_missing_source_is_fatal_and_writes_nothing(self):
        good = self.write_source("good.txt", "example.com\n")
        missing = os.path.join(self.dir, "nope.txt")
        code, _, err = self.run_tool(["-o", self.out, good, missing])
        self.assertNotEqual(code, 0)
        self.assertIn("nope.txt", err)
        self.assertFalse(os.path.exists(self.out))

    def test_empty_source_is_fatal(self):
        src = self.write_source("empty.txt", "! only a comment\n")
        code, _, _ = self.run_tool(["-o", self.out, src])
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.out))

    def test_bad_encoding_line_dropped_not_repaired(self):
        # b"exam\xffple.com" must NOT become example.com.
        hashes, _, err = self.build(
            b"exam\xffple.com\nvalid.example.org\n")
        self.assertNotIn(bb.fnv1a64("example.com"), hashes)
        self.assertIn(bb.fnv1a64("valid.example.org"), hashes)
        self.assertIn("bad-encoding=1", err)


class TestCapDeterminism(ToolTestCase):
    LINES = ["zzz.example.com", "a.example.com", "example.com",
             "bb.example.org", "example.org", "c.example.net"]

    def test_cap_is_order_independent(self):
        outputs = []
        for i, lines in enumerate([self.LINES, list(reversed(self.LINES))]):
            src = self.write_source(f"list{i}.txt", "\n".join(lines) + "\n")
            out = os.path.join(self.dir, f"out{i}.bin")
            code, _, err = self.run_tool(["-o", out, "--max", "3", src])
            self.assertEqual(code, 0, err)
            with open(out, "rb") as fh:
                outputs.append(fh.read())
        self.assertEqual(outputs[0], outputs[1])
        # Most general first: the three 2-label domains survive the cap.
        hashes = read_hashes(os.path.join(self.dir, "out0.bin"))
        self.assertEqual(set(hashes), {bb.fnv1a64(d) for d in
                                       ["example.com", "example.org",
                                        "c.example.net"]})


class TestAtomicWrite(ToolTestCase):
    def test_failed_build_preserves_previous_output(self):
        with open(self.out, "wb") as fh:
            fh.write(b"PREVIOUS-VALID")
        missing = os.path.join(self.dir, "nope.txt")
        code, _, _ = self.run_tool(["-o", self.out, missing])
        self.assertNotEqual(code, 0)
        with open(self.out, "rb") as fh:
            self.assertEqual(fh.read(), b"PREVIOUS-VALID")

    def test_replace_failure_preserves_previous_and_cleans_temp(self):
        with open(self.out, "wb") as fh:
            fh.write(b"PREVIOUS-VALID")
        src = self.write_source("list.txt", "example.com\n")
        with mock.patch("os.replace", side_effect=OSError("boom")):
            code, _, _ = self.run_tool(["-o", self.out, src])
        self.assertNotEqual(code, 0)
        with open(self.out, "rb") as fh:
            self.assertEqual(fh.read(), b"PREVIOUS-VALID")
        leftovers = [n for n in os.listdir(self.dir) if n.endswith(".tmp")]
        self.assertEqual(leftovers, [])


class FakeResponse:
    """Minimal urlopen response: context manager, headers, chunked read."""

    def __init__(self, body, url="https://lists.example.com/list.txt",
                 headers=None):
        self._body = body
        self._pos = 0
        self._url = url
        self.headers = headers if headers is not None else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return self._url

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._body) - self._pos
        chunk = self._body[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append((req.full_url, timeout))
        return self.response


class TestSourceFetching(ToolTestCase):
    """https-only, no redirect downgrade, size caps, timeout."""

    def test_http_and_other_schemes_refused_before_network(self):
        opener = FakeOpener(FakeResponse(b"example.com\n"))
        for src in ["http://lists.example.com/list.txt",
                    "ftp://lists.example.com/list.txt",
                    "file:///etc/passwd"]:
            with self.assertRaises(bb.SourceError, msg=src) as ctx:
                bb.read_source(src, opener=opener)
            self.assertIn("only https://", str(ctx.exception))
        self.assertEqual(opener.calls, [])  # never touched the network

    def test_http_source_fails_build_and_writes_nothing(self):
        code, _, err = self.run_tool(
            ["-o", self.out, "http://lists.example.com/list.txt"])
        self.assertNotEqual(code, 0)
        self.assertIn("only https://", err)
        self.assertFalse(os.path.exists(self.out))

    def test_https_download_passes_timeout(self):
        opener = FakeOpener(FakeResponse(b"example.com\n"))
        data = bb.read_source("https://lists.example.com/list.txt",
                              timeout=7, opener=opener)
        self.assertEqual(data, b"example.com\n")
        self.assertEqual(opener.calls,
                         [("https://lists.example.com/list.txt", 7)])

    def test_redirect_downgrade_refused(self):
        handler = bb._HttpsOnlyRedirectHandler()
        req = bb.urllib.request.Request("https://lists.example.com/a")
        with self.assertRaises(bb.SourceError) as ctx:
            handler.redirect_request(
                req, None, 302, "Found", {},
                "http://lists.example.com/b")
        self.assertIn("no downgrade", str(ctx.exception))
        # https -> https redirect is fine and keeps the request.
        new_req = handler.redirect_request(
            req, None, 302, "Found", {}, "https://cdn.example.com/b")
        self.assertEqual(new_req.full_url, "https://cdn.example.com/b")

    def test_final_url_not_https_refused(self):
        # Even if some opener followed a downgrade, the result is refused.
        opener = FakeOpener(FakeResponse(
            b"example.com\n", url="http://lists.example.com/list.txt"))
        with self.assertRaises(bb.SourceError):
            bb.read_source("https://lists.example.com/list.txt",
                           opener=opener)

    def test_oversized_download_refused_while_streaming(self):
        opener = FakeOpener(FakeResponse(b"x" * 10000))
        with self.assertRaises(bb.SourceError) as ctx:
            bb.read_source("https://lists.example.com/big.txt",
                           max_bytes=1000, opener=opener)
        self.assertIn("cap", str(ctx.exception))

    def test_content_length_over_cap_refused_up_front(self):
        opener = FakeOpener(FakeResponse(
            b"example.com\n", headers={"Content-Length": "999999999"}))
        with self.assertRaises(bb.SourceError) as ctx:
            bb.read_source("https://lists.example.com/list.txt",
                           max_bytes=1000, opener=opener)
        self.assertIn("Content-Length", str(ctx.exception))

    def test_local_file_over_per_source_cap_refused(self):
        src = self.write_source("big.txt", "a.example.com\n" * 100)
        code, _, err = self.run_tool(
            ["-o", self.out, "--max-source-bytes", "100", src])
        self.assertNotEqual(code, 0)
        self.assertIn("cap", err)
        self.assertFalse(os.path.exists(self.out))

    def test_total_cap_across_sources_refused(self):
        one = self.write_source("one.txt", "a.example.com\n" * 10)   # 140 B
        two = self.write_source("two.txt", "b.example.com\n" * 10)   # 140 B
        code, _, err = self.run_tool(
            ["-o", self.out, "--max-source-bytes", "1000",
             "--max-total-bytes", "200", one, two])
        self.assertNotEqual(code, 0)
        self.assertIn("--max-total-bytes", err)
        self.assertFalse(os.path.exists(self.out))
        # Same sources under a sufficient total cap build fine.
        code, _, err = self.run_tool(
            ["-o", self.out, "--max-total-bytes", "1000", one, two])
        self.assertEqual(code, 0, err)

    def test_bad_cap_and_timeout_args_refused(self):
        src = self.write_source("list.txt", "example.com\n")
        for extra in (["--max-source-bytes", "0"],
                      ["--max-total-bytes", "-1"],
                      ["--timeout", "0"],
                      ["--timeout", "99999"]):
            code, _, _ = self.run_tool(["-o", self.out, *extra, src])
            self.assertNotEqual(code, 0, extra)
            self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
