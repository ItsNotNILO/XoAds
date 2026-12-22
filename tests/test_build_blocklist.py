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
        self.assertEqual(len(hashes), 3)
        self.assertIn(bb.fnv1a64("doubleclick.net"), hashes)
        # read_hashes already asserted magic/count/CRC/strict sort.


class TestNormalize(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(bb.normalize("Example.COM."), "example.com")
        self.assertEqual(bb.normalize("*.example.com"), "example.com")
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
                         ["ads.example.com"])
        self.assertEqual(bb.parse_line("||ads.example.com^$important").blocks,
                         ["ads.example.com"])
        self.assertEqual(bb.parse_line("@@||good.example.com^").allows,
                         ["good.example.com"])
        self.assertEqual(bb.parse_line("||good.example.com^$badfilter").allows,
                         ["good.example.com"])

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
            ["ads.example.com", "tracker.example.com"])
        self.assertEqual(bb.parse_line("::1 ip6-localhost").blocks, [])
        self.assertEqual(bb.parse_line("plain.example.com").blocks,
                         ["plain.example.com"])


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
        self.assertEqual(hashes, [bb.fnv1a64("other.org")])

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


class TestMaxAndSources(ToolTestCase):
    def test_max_out_of_range_is_fatal(self):
        src = self.write_source("list.txt", "example.com\n")
        for bad in ["0", "-1", "75001", "100000"]:
            code, _, err = self.run_tool(["-o", self.out, "--max", bad, src])
            self.assertNotEqual(code, 0, bad)
            self.assertIn("75000", err)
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


if __name__ == "__main__":
    unittest.main()
