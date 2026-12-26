"""Docs consistency with the installer relit as pre-release (r18).

History: v1.1.1/v1.1.2 panel/setup never loads (availableForWrite
bug); the installer was suspended on main on 2026-12-22. On
2026-12-24, by Danilo's explicit order, the installer was relit
with the v1.1.3 r14 pre-release for the from-zero browser-install
bench test (no GitHub release/tag yet). These checks lock that
state consciously: manifest present pointing at the r18 factory
bins, default blocklist published and verified, site/README
status honest (pre-release, r18 not board-retested, classic not
hardware-tested, v1.1.1/v1.1.2 still do-not-flash).

Run: python3 -m unittest discover -s tests -p 'test_*.py'
"""
import hashlib
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class TestInstallerRelitPreRelease(unittest.TestCase):
    def test_manifest_points_at_r18_factory_bins(self):
        manifest = json.loads(read(os.path.join("docs", "manifest.json")))
        self.assertEqual(manifest["version"], "1.1.3")
        self.assertIs(manifest["new_install_prompt_erase"], True)
        # r18: chipFamily/path/offset exact -- a swapped family
        # would flash the wrong chip image.
        self.assertEqual(manifest["builds"], [
            {"chipFamily": "ESP32", "parts": [{
                "path": "firmware/XoAds-v1.1.3-ESP32-factory.bin",
                "offset": 0}]},
            {"chipFamily": "ESP32-C3", "parts": [{
                "path": "firmware/XoAds-v1.1.3-ESP32-C3-factory.bin",
                "offset": 0}]},
        ])
        paths = [part["path"] for build in manifest["builds"]
                 for part in build["parts"]]
        for rel in paths:
            self.assertTrue(os.path.exists(os.path.join(ROOT, "docs", rel)),
                            rel)

    def test_no_old_factory_bins_under_docs(self):
        found = []
        for dirpath, _dirnames, filenames in os.walk(
                os.path.join(ROOT, "docs")):
            for name in filenames:
                if name.endswith("-factory.bin") and "v1.1.3" not in name:
                    found.append(os.path.relpath(
                        os.path.join(dirpath, name), ROOT))
        self.assertEqual(found, [], "old factory bins under docs/: %s" % found)

    def test_blocklist_published_and_hashes_match(self):
        sums = {}
        for line in read(os.path.join("docs", "SHA256SUMS.txt")).splitlines():
            if line and not line.startswith("#"):
                digest, rel = line.split(None, 1)
                sums[rel.strip()] = digest
        self.assertIn("blocklist.bin", sums)
        for rel, digest in sums.items():
            with open(os.path.join(ROOT, "docs", rel), "rb") as fh:
                actual = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(actual, digest, rel)

    def test_site_has_install_button_and_honest_status(self):
        site = read(os.path.join("docs", "index.html"))
        self.assertIn('<esp-web-install-button manifest="manifest.json">',
                      site)
        self.assertIn("vendor/esp-web-tools-10.5.2/install-button.js", site)
        for text in ("Pré-release v1.1.3 (r25)",
                     "Pre-release v1.1.3 (r25)",
                     "Não grave a v1.1.1 nem a v1.1.2",
                     "Do not flash v1.1.1 or v1.1.2"):
            self.assertIn(text, site)
        for stale in ("Instalador suspenso", "Installer suspended",
                      "não há versão instalável",
                      "no installable version"):
            self.assertNotIn(stale, site)

    def test_readmes_warn_and_do_not_link_kit(self):
        en = read("README.md")
        pt = read("README.pt-BR.md")
        self.assertIn("pre-release", en.lower())
        self.assertIn("do not flash v1.1.1 or v1.1.2", en)
        self.assertIn("pré-release", pt.lower())
        self.assertIn("não grave a v1.1.1 nem a v1.1.2", pt)
        for name, text in (("README.md", en), ("README.pt-BR.md", pt)):
            self.assertNotIn(
                "releases/tag/v1.1.2", text,
                "%s links the v1.1.2 kit as an install path" % name)
            self.assertNotIn("Installer suspended", text, name)
            self.assertNotIn("Instalador suspenso", text, name)


class TestFactoryBinsMatchSourceR17(unittest.TestCase):
    """r15 audits: installer bins were r14 while source was r15 and
    every suite stayed green. Bins must carry the current revision
    marker and r15+ behavior strings, never the old failure text."""

    def test_bins_carry_revision_marker(self):
        import re as _re
        config = read(os.path.join("src", "config.h"))
        rev = _re.search(r'#define FW_REVISION "(r\d+)"', config).group(1)
        for rel in ("firmware/XoAds-v1.1.3-ESP32-factory.bin",
                    "firmware/XoAds-v1.1.3-ESP32-C3-factory.bin"):
            with open(os.path.join(ROOT, "docs", rel), "rb") as fh:
                data = fh.read()
            self.assertIn(("XOADS_REVISION=" + rev + ";").encode(), data, rel)
            self.assertIn(b"Blocklist download failed: stage=", data, rel)
            self.assertIn(b"netSel", data, rel)
            # Tester r18 G19: forged marker on r16 bin stayed green;
            # r18 behavior strings must be inside the image.
            for needle in (b"download_failed", b"update_failed",
                           b"updateCheckFailed", b"blfailmsg",
                           b"download_abandoned", b"url_changed",
                           b"seed only"):
                self.assertIn(needle, data, rel)
            self.assertNotIn(b"Download incompleto", data, rel)
            self.assertNotIn(b"<datalist", data, rel)


    def test_sums_has_both_factory_lines(self):
        # r18: removing factory lines from SUMS passed with an
        # adulterated bin (audit r17 forge table).
        rels = [line.split(None, 1)[1].strip()
                for line in read(os.path.join("docs", "SHA256SUMS.txt")).splitlines()
                if line and not line.startswith("#")]
        for rel in ("firmware/XoAds-v1.1.3-ESP32-factory.bin",
                    "firmware/XoAds-v1.1.3-ESP32-C3-factory.bin",
                    "blocklist.bin"):
            self.assertIn(rel, rels)

    def test_site_hashes_match_sums(self):
        site = read(os.path.join("docs", "index.html"))
        for line in read(os.path.join("docs", "SHA256SUMS.txt")).splitlines():
            if line and not line.startswith("#"):
                digest, rel = line.split(None, 1)
                self.assertIn(digest, site, rel)

    def test_bins_chip_id_and_src_hash(self):
        # Hunter r16: swapped classic/C3 bins passed the suite.
        # chip_id at app offset 0x10000+12; bootloader offsets differ.
        import hashlib as _h, re as _re, struct as _s
        config = read(os.path.join("src", "config.h"))
        src_hash = _re.search(r'#define FW_SRC_HASH "([0-9a-f]+)"',
                              config).group(1)
        h = _h.sha256()
        # r18: build inputs outside src/ also decide the image;
        # editing them without rebuild must light the suite.
        for rel in ("partitions.csv", "platformio.ini"):
            with open(os.path.join(ROOT, rel), "rb") as fh:
                h.update(rel.encode()); h.update(fh.read())
        # r18: include/ and lib/ are build inputs too (audit r17:
        # a new include/WiFi.h passed outside the source hash).
        for sub in ("src", "include", "lib", "boards"):
            base = os.path.join(ROOT, sub)
            if not os.path.isdir(base):
                continue
            for dirpath, _dirs, files in os.walk(base):
                _dirs.sort()
                for name in sorted(files):
                    rel = os.path.relpath(
                        os.path.join(dirpath, name), ROOT)
                    with open(os.path.join(dirpath, name), "rb") as fh:
                        data = fh.read()
                    if rel == os.path.join("src", "config.h"):
                        data = _re.sub(
                            rb"#define FW_(REVISION|SRC_HASH).*\n",
                            b"", data)
                    h.update(rel.replace(os.sep, "/").encode()); h.update(data)
        self.assertEqual(h.hexdigest()[:12], src_hash,
                         "build inputs changed without FW_SRC_HASH bump+rebuild")
        for rel, chip_id, boot_off in (
                ("firmware/XoAds-v1.1.3-ESP32-factory.bin", 0, 0x1000),
                ("firmware/XoAds-v1.1.3-ESP32-C3-factory.bin", 5, 0x0)):
            with open(os.path.join(ROOT, "docs", rel), "rb") as fh:
                data = fh.read()
            self.assertEqual(data[boot_off], 0xE9, rel)
            self.assertEqual(data[0x10000], 0xE9, rel)
            self.assertEqual(
                _s.unpack("<H", data[0x10000 + 12:0x10000 + 14])[0],
                chip_id, rel)
            self.assertIn(("XOADS_SRC=" + src_hash + ";").encode(),
                          data, rel)

class TestFactoryImageIntegrityR17(unittest.TestCase):
    """Claude r16: marker pasted on an old/adulterated/truncated bin
    stayed green. The appended ESP image SHA-256 covers every byte
    of bootloader+app (roots, panel, code); partition table must
    match partitions.csv entry-for-entry with its MD5; gaps must be
    erased flash; file must end exactly at the app image end."""

    def _image_end(self, data, off, chip_id, rel):
        import hashlib as _h, struct as _s
        self.assertEqual(data[off], 0xE9, rel)
        self.assertEqual(_s.unpack("<H", data[off+12:off+14])[0],
                         chip_id, rel)
        self.assertEqual(data[off+23], 1, rel + " hash_appended")
        p = off + 24
        for _ in range(data[off+1]):
            _addr, ln = _s.unpack("<II", data[p:p+8])
            p += 8 + ln
            self.assertLessEqual(p, len(data), rel + " truncated seg")
        q = off + (p - off) + ((15 - (p - off)) % 16)  # checksum
        self.assertEqual(data[p:q], b"\x00" * (q - p), rel + " pad")
        self.assertEqual(data[q+1:q+33],
                         _h.sha256(data[off:q+1]).digest(),
                         rel + " appended SHA (adulterated/truncated)")
        return q + 33

    def test_images_partitions_gaps_exact(self):
        import csv as _csv, hashlib as _h, io as _io, struct as _s
        rows = []
        for line in read("partitions.csv").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                f = [x.strip() for x in line.split(",")]
                rows.append((f[0], f[1], f[2],
                             int(f[3], 0), int(f[4], 0)))
        types = {"app": 0, "data": 1}
        subs = {("app", "ota_0"): 0x10, ("app", "ota_1"): 0x11,
                ("data", "nvs"): 2, ("data", "ota"): 0,
                ("data", "spiffs"): 0x82}
        for rel, chip_id, boot_off in (
                ("firmware/XoAds-v1.1.3-ESP32-factory.bin", 0, 0x1000),
                ("firmware/XoAds-v1.1.3-ESP32-C3-factory.bin", 5, 0x0)):
            with open(os.path.join(ROOT, "docs", rel), "rb") as fh:
                data = fh.read()
            boot_end = self._image_end(data, boot_off, chip_id, rel)
            self.assertLessEqual(boot_end, 0x8000, rel + " boot overlap")
            # partition table at 0x8000 matches csv + MD5 entry
            entries, p = [], 0x8000
            while data[p:p+2] == b"\xaa\x50":
                typ, sub, off, size = _s.unpack("<BBII", data[p+2:p+12])
                name = data[p+12:p+28].split(b"\x00")[0].decode()
                entries.append((name, typ, sub, off, size)); p += 32
            self.assertEqual(data[p:p+2], b"\xeb\xeb", rel + " md5 mark")
            self.assertEqual(data[p+16:p+32],
                             _h.md5(data[0x8000:p]).digest(), rel)
            want = [(n, types[t], subs[(t, st)], o, z)
                    for n, t, st, o, z in rows]
            self.assertEqual(entries, want, rel + " partitions vs csv")
            # otadata canonical: seq1 valid CRC, rest erased
            ota = data[0xE000:0x10000]
            self.assertEqual(_s.unpack("<I", ota[0:4])[0], 1, rel)
            self.assertEqual(ota[4:28], b"\xff" * 24, rel)
            import zlib as _z
            self.assertEqual(_s.unpack("<I", ota[28:32])[0],
                             _z.crc32(ota[0:4], 0xFFFFFFFF) & 0xFFFFFFFF, rel + " ota crc")
            self.assertEqual(ota[32:4096], b"\xff" * (4096 - 32), rel)
            self.assertEqual(_s.unpack("<I", ota[4096:4100])[0], 0, rel)
            self.assertEqual(ota[4100:], b"\xff" * (len(ota) - 4100), rel)
            app_end = self._image_end(data, 0x10000, chip_id, rel)
            self.assertLessEqual(app_end - 0x10000, 0x160000,
                                 rel + " app exceeds OTA slot")
            self.assertEqual(len(data), app_end,
                             rel + " truncated or trailing garbage")
            for a, b in ((0, boot_off), (boot_end, 0x8000),
                         (p + 32, 0xE000)):
                self.assertEqual(data[a:b], b"\xff" * (b - a),
                                 rel + " gap not erased flash")


class TestPhoneHomeDisclosed(unittest.TestCase):
    """r13: the default blocklist URL is a phone-home by default;
    READMEs and site must disclose it and the opt-out, and must
    not carry the stale pre-smoke status or the old 8/client cap."""

    def test_default_url_and_optout_disclosed(self):
        for rel in ("README.md", "README.pt-BR.md", "docs/index.html"):
            text = read(rel)
            self.assertIn("itsnotnilo.github.io/XoAds/blocklist.bin",
                          text, rel)
            self.assertIn("phone-home", text.lower(), rel)

    def test_no_stale_status_or_cap(self):
        for rel in ("README.md", "README.pt-BR.md", "docs/index.html"):
            text = read(rel)
            for stale in ("max 8 per client", "máx. 8 por cliente",
                          "r11.2 local", "r11.2 fix local",
                          "blocklist upload and actual blocking still",
                          "falta carregar a lista"):
                self.assertNotIn(stale, text, "%s: %s" % (rel, stale))


if __name__ == "__main__":
    unittest.main()
