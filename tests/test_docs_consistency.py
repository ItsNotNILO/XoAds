"""Docs consistency with the installer relit as pre-release (r14).

History: v1.1.1/v1.1.2 panel/setup never loads (availableForWrite
bug); the installer was suspended on main on 2026-12-22. On
2026-12-24, by Danilo's explicit order, the installer was relit
with the v1.1.3 r14 pre-release for the from-zero browser-install
bench test (no GitHub release/tag yet). These checks lock that
state consciously: manifest present pointing at the r14 factory
bins, default blocklist published and verified, site/README
status honest (pre-release, r14 not board-retested, classic not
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
    def test_manifest_points_at_r14_factory_bins(self):
        manifest = json.loads(read(os.path.join("docs", "manifest.json")))
        self.assertEqual(manifest["version"], "1.1.3")
        paths = sorted(part["path"] for build in manifest["builds"]
                       for part in build["parts"])
        self.assertEqual(paths, [
            "firmware/XoAds-v1.1.3-ESP32-C3-factory.bin",
            "firmware/XoAds-v1.1.3-ESP32-factory.bin",
        ])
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
        for text in ("Pré-release v1.1.3 (r14)",
                     "Pre-release v1.1.3 (r14)",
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
