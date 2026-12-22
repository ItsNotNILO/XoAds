"""PlatformIO post-build gate: firmware.bin must fit the OTA app slot.

The re-audit found the ESP32-C3 image larger than its partition while
PlatformIO reported 98% (it measures ELF sections, not the final image
with padding/hash). This script fails the build instead of shipping an
image the bootloader/OTA would reject.

It also forces the firmware image to be regenerated on every build
(AlwaysBuild): an incremental build that only touched partitions.csv
previously skipped the gate entirely and passed with a slot smaller
than the image.
"""
import csv
import os


def app_slot_size(table_path):
    sizes = []
    with open(table_path, newline="") as fh:
        for row in csv.reader(fh):
            cells = [c.strip() for c in row if c.strip()]
            if len(cells) >= 5 and cells[1] == "app" and cells[2].startswith("ota_"):
                sizes.append(int(cells[4], 0))
    if not sizes:
        raise SystemExit("check_firmware_size: no OTA app partition found")
    return min(sizes)


def check_image_size(size, slot):
    """Raise SystemExit if the image does not fit; return headroom."""
    if size > slot:
        raise SystemExit(
            f"FATAL: firmware.bin ({size} B) exceeds OTA app slot ({slot} B) "
            f"by {size - slot} B — shrink the image or grow the partition.")
    return slot - size


try:
    Import("env")  # noqa: F821 - provided by PlatformIO/SCons
except Exception:
    env = None  # imported by unit tests

if env is not None:
    def check_size(source, target, env):
        path = str(target[0])
        size = os.path.getsize(path)
        slot = app_slot_size(os.path.join(env["PROJECT_DIR"], "partitions.csv"))
        headroom = check_image_size(size, slot)
        print(f"firmware size gate: {size} bytes, OTA slot {slot} bytes, "
              f"headroom {headroom} bytes")

    env.AddPostAction("$BUILD_DIR/firmware.bin", check_size)  # noqa: F821
    # Always regenerate + re-check the image, even on incremental
    # builds where only partitions.csv changed.
    env.AlwaysBuild("$BUILD_DIR/firmware.bin")  # noqa: F821
