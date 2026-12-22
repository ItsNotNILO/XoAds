"""Unit tests for tools/check_firmware_size.py (the OTA slot gate)
and tools/make_factory_bins.py (factory image assembly + hashes)."""
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_tool(name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "tools", name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load_tool("check_firmware_size")
factory = load_tool("make_factory_bins")

# A complete, valid table (mirrors the real partitions.csv layout).
VALID_TABLE = """\
# Name,     Type, SubType, Offset,   Size,     Flags
nvs,        data, nvs,     0x9000,   0x5000,
otadata,    data, ota,     0xe000,   0x2000,
app0,       app,  ota_0,   0x10000,  0x160000,
app1,       app,  ota_1,   0x170000, 0x160000,
spiffs,     data, spiffs,  0x2D0000, 0x130000,
"""


class SizeGateTest(unittest.TestCase):
    def test_real_partitions_slot(self):
        slot = gate.app_slot_size(os.path.join(ROOT, "partitions.csv"))
        self.assertEqual(slot, 0x160000)

    def test_fits_returns_headroom(self):
        self.assertEqual(gate.check_image_size(100, 160), 60)
        self.assertEqual(gate.check_image_size(160, 160), 0)

    def test_oversized_fails(self):
        with self.assertRaises(SystemExit):
            gate.check_image_size(0x160001, 0x160000)

    def test_smaller_slot_from_edited_table(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("app0, app, ota_0, 0x10000, 0x100000,\n")
            fh.write("app1, app, ota_1, 0x110000, 0x100000,\n")
            path = fh.name
        try:
            self.assertEqual(gate.app_slot_size(path), 0x100000)
            with self.assertRaises(SystemExit):
                gate.check_image_size(0x140000, gate.app_slot_size(path))
        finally:
            os.unlink(path)


class LayoutValidationTest(unittest.TestCase):
    def write_table(self, text):
        fh = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def assert_invalid(self, text, needle, require_complete=False):
        path = self.write_table(text)
        with self.assertRaises(SystemExit) as ctx:
            gate.validate_partitions(path,
                                     require_complete=require_complete)
        self.assertIn(needle, str(ctx.exception))

    def test_real_table_is_complete_and_valid(self):
        parts = gate.validate_partitions(
            os.path.join(ROOT, "partitions.csv"), require_complete=True)
        self.assertEqual({p["name"] for p in parts},
                         {"nvs", "otadata", "app0", "app1", "spiffs"})

    def test_valid_table_and_blank_offset_autolayout(self):
        path = self.write_table(VALID_TABLE)
        self.assertEqual(gate.app_slot_size(path), 0x160000)
        # Blank offsets are computed (ESP-IDF style), not column-shifted.
        blank = VALID_TABLE.replace("0x170000", "").replace("0x2D0000", "")
        parts = gate.validate_partitions(self.write_table(blank),
                                         require_complete=True)
        offsets = {p["name"]: p["offset"] for p in parts}
        self.assertEqual(offsets["app1"], 0x170000)
        self.assertEqual(offsets["spiffs"], 0x2D0000)

    def test_overlap_fails(self):
        self.assert_invalid(
            VALID_TABLE.replace("0x170000", "0x160000"), "overlap")

    def test_beyond_4mib_fails(self):
        self.assert_invalid(
            VALID_TABLE.replace("0x130000", "0x140000"), "beyond")

    def test_unequal_ota_slots_fail(self):
        self.assert_invalid(
            VALID_TABLE.replace("app1,       app,  ota_1,   0x170000, 0x160000",
                                "app1,       app,  ota_1,   0x170000, 0x150000"),
            "same size")

    def test_misaligned_offsets_fail(self):
        # App partition not 64 KiB aligned.
        self.assert_invalid(
            VALID_TABLE.replace("0x10000,  0x160000", "0x11000,  0x160000"),
            "aligned")
        # Data partition not 4 KiB aligned.
        self.assert_invalid(
            VALID_TABLE.replace("0x9000,", "0x9100,"), "aligned")

    def test_partition_over_table_fails(self):
        self.assert_invalid(
            VALID_TABLE.replace("0x9000,", "0x8000,"), "partition table")

    def test_duplicate_name_and_junk_fail(self):
        self.assert_invalid(VALID_TABLE + "nvs, data, nvs, 0x3F0000, 0x1000,\n",
                            "duplicate")
        self.assert_invalid("app0, app, ota_0, banana, 0x100000,\n",
                            "unparseable")
        self.assert_invalid("app0, wat, ota_0, 0x10000, 0x100000,\n",
                            "unknown type")
        self.assert_invalid("# only a comment\n", "no partitions")

    def test_complete_requirements(self):
        # Missing otadata / filesystem / second OTA slot.
        self.assert_invalid(
            VALID_TABLE.replace("otadata,    data, ota,     0xe000,   0x2000,\n", ""),
            "missing", require_complete=True)
        self.assert_invalid(
            VALID_TABLE.replace("spiffs,     data, spiffs,", "spiffs,     data, fat,"),
            "filesystem", require_complete=True)
        # otadata must be exactly 0x2000.
        self.assert_invalid(
            VALID_TABLE.replace("0xe000,   0x2000", "0xe000,   0x1000"),
            "0x2000", require_complete=True)
        # ...but the bare slot query (existing tests) needs no otadata.
        path = self.write_table(
            "app0, app, ota_0, 0x10000, 0x100000,\n"
            "app1, app, ota_1, 0x110000, 0x100000,\n")
        self.assertEqual(gate.app_slot_size(path), 0x100000)

    def test_empty_image_fails(self):
        with self.assertRaises(SystemExit):
            gate.check_image_size(0, 0x160000)


class FailLoudEnvTest(unittest.TestCase):
    """The gate must never silently switch itself off in a build."""

    def exec_gate(self, extra_globals):
        with open(os.path.join(ROOT, "tools", "check_firmware_size.py")) as fh:
            source = fh.read()
        namespace = {"__name__": "check_firmware_size_under_test",
                     "__file__": os.path.join(
                         ROOT, "tools", "check_firmware_size.py")}
        namespace.update(extra_globals)
        exec(compile(source, "check_firmware_size.py", "exec"), namespace)
        return namespace

    def test_unit_test_import_has_no_env(self):
        self.assertIsNone(gate.env)

    def test_import_raising_fails_loud(self):
        def broken_import(*args):
            raise RuntimeError("no env for you")
        with self.assertRaises(SystemExit) as ctx:
            self.exec_gate({"Import": broken_import})
        self.assertIn("refusing to build", str(ctx.exception))

    def test_import_without_env_fails_loud(self):
        with self.assertRaises(SystemExit):
            self.exec_gate({"Import": lambda *args: None})

    def test_missing_import_under_platformio_fails_loud(self):
        with mock.patch.dict(os.environ, {"PLATFORMIO_CORE_DIR": "/x"}):
            with self.assertRaises(SystemExit) as ctx:
                self.exec_gate({})
        self.assertIn("did not provide Import", str(ctx.exception))

    def test_working_env_registers_gate(self):
        calls = []

        class FakeEnv(dict):
            def AddPostAction(self, target, action):
                calls.append(("post", target))

            def AlwaysBuild(self, target):
                calls.append(("always", target))

        fake = FakeEnv(PROJECT_DIR=ROOT)
        namespace = {}

        def fake_import(*args):
            namespace["env"] = fake

        namespace["Import"] = fake_import
        # exec_gate copies globals into its own namespace, so emulate
        # SCons by having Import write into that namespace: run the
        # exec with namespace as the globals dict directly.
        with open(os.path.join(ROOT, "tools", "check_firmware_size.py")) as fh:
            source = fh.read()
        namespace["__name__"] = "check_firmware_size_under_test"
        exec(compile(source, "check_firmware_size.py", "exec"), namespace)
        self.assertIs(namespace["env"], fake)
        self.assertEqual(calls, [("post", "$BUILD_DIR/firmware.bin"),
                                 ("always", "$BUILD_DIR/firmware.bin")])


class FactoryBinsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.partitions = gate.validate_partitions(
            os.path.join(ROOT, "partitions.csv"), require_complete=True)
        self.boot_app0 = os.path.join(self.dir, "boot_app0.bin")
        with open(self.boot_app0, "wb") as fh:
            fh.write(b"\x01" + b"\xff" * 8191)

    def make_build(self, env_name, app_size=1000, bootloader_size=500):
        build = os.path.join(self.dir, env_name)
        os.makedirs(build)
        with open(os.path.join(build, "bootloader.bin"), "wb") as fh:
            fh.write(b"\xe9" + b"B" * (bootloader_size - 1))
        with open(os.path.join(build, "partitions.bin"), "wb") as fh:
            fh.write(b"\xaa\x50" + b"P" * 3070)
        with open(os.path.join(build, "firmware.bin"), "wb") as fh:
            fh.write(b"\xe9" + b"A" * (app_size - 1))
        return build

    def test_offsets_and_padding_per_chip(self):
        esp32 = factory.build_factory_image(
            "esp32", self.make_build("esp32dev"), self.partitions,
            self.boot_app0)
        self.assertEqual(esp32[:0x1000], b"\xff" * 0x1000)  # ROM gap
        self.assertEqual(esp32[0x1000], 0xE9)                # bootloader
        self.assertEqual(esp32[0x8000:0x8002], b"\xaa\x50")  # table
        self.assertEqual(esp32[0xE000], 0x01)                # boot_app0
        self.assertEqual(esp32[0x10000], 0xE9)               # app at ota_0
        self.assertEqual(len(esp32), 0x10000 + 1000)

        c3 = factory.build_factory_image(
            "esp32c3", self.make_build("esp32-c3"), self.partitions,
            self.boot_app0)
        self.assertEqual(c3[0], 0xE9)                        # bootloader at 0
        self.assertEqual(c3[0x8000:0x8002], b"\xaa\x50")
        self.assertEqual(c3[0xE000], 0x01)
        self.assertEqual(c3[0x10000], 0xE9)

    def test_rejects_bad_parts(self):
        build = self.make_build("esp32dev", app_size=0x160001)
        with self.assertRaises(factory.FactoryError) as ctx:
            factory.build_factory_image("esp32", build, self.partitions,
                                        self.boot_app0)
        self.assertIn("exceeds the OTA app slot", str(ctx.exception))

        build = self.make_build("esp32-c3")
        with open(os.path.join(build, "firmware.bin"), "wb") as fh:
            fh.write(b"NOPE" + b"A" * 100)
        with self.assertRaises(factory.FactoryError) as ctx:
            factory.build_factory_image("esp32c3", build, self.partitions,
                                        self.boot_app0)
        self.assertIn("magic", str(ctx.exception))

        with self.assertRaises(factory.FactoryError):
            factory.build_factory_image(
                "esp32", os.path.join(self.dir, "missing"),
                self.partitions, self.boot_app0)
        with self.assertRaises(factory.FactoryError):
            factory.merge_parts([(0, b"1234", "a"), (2, b"5678", "b")])

    def test_main_writes_bins_sums_and_manifest(self):
        root = os.path.join(self.dir, "repo")
        shutil.copy(os.path.join(ROOT, "partitions.csv"),
                    os.path.join(self._mkdir(root), "partitions.csv"))
        for env_name in ("esp32dev", "esp32-c3"):
            build = os.path.join(root, ".pio", "build", env_name)
            os.makedirs(build)
            for name, data in (("bootloader.bin", b"\xe9" + b"B" * 499),
                               ("partitions.bin", b"\xaa\x50" + b"P" * 3070),
                               ("firmware.bin", b"\xe9" + b"A" * 999)):
                with open(os.path.join(build, name), "wb") as fh:
                    fh.write(data)
        code = factory.main(["--version", "9.9.9", "--root", root,
                             "--boot-app0", self.boot_app0,
                             "--update-manifest"])
        self.assertEqual(code, 0)
        sums = {}
        with open(os.path.join(root, "docs", "SHA256SUMS.txt")) as fh:
            for line in fh:
                if line.startswith("#") or not line.strip():
                    continue
                digest, rel = line.split()
                sums[rel] = digest
        self.assertEqual(set(sums), {
            "firmware/XoAds-v9.9.9-ESP32-factory.bin",
            "firmware/XoAds-v9.9.9-ESP32-C3-factory.bin"})
        for rel, digest in sums.items():
            with open(os.path.join(root, "docs", rel), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(),
                                 digest)
        with open(os.path.join(root, "docs", "manifest.json")) as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["version"], "9.9.9")
        self.assertEqual(
            [b["chipFamily"] for b in manifest["builds"]],
            ["ESP32", "ESP32-C3"])

    def _mkdir(self, path):
        os.makedirs(path)
        return path

    def test_main_failure_writes_nothing(self):
        root = os.path.join(self.dir, "empty-repo")
        os.makedirs(root)
        shutil.copy(os.path.join(ROOT, "partitions.csv"),
                    os.path.join(root, "partitions.csv"))
        code = factory.main(["--version", "9.9.9", "--root", root,
                             "--boot-app0", self.boot_app0])
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(os.path.join(root, "docs")))
        self.assertEqual(factory.main(["--version", "v9.9.9"]), 2)


if __name__ == "__main__":
    unittest.main()
