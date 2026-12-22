"""Unit tests for tools/check_firmware_size.py (the OTA slot gate)."""
import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "check_firmware_size", os.path.join(ROOT, "tools", "check_firmware_size.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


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


if __name__ == "__main__":
    unittest.main()
