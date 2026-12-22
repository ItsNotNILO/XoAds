"""PlatformIO post-build gate: firmware.bin must fit the OTA app slot.

The re-audit found the ESP32-C3 image larger than its partition while
PlatformIO reported 98% (it measures ELF sections, not the final image
with padding/hash). This script fails the build instead of shipping an
image the bootloader/OTA would reject.

It also forces the firmware image to be regenerated on every build
(AlwaysBuild): an incremental build that only touched partitions.csv
previously skipped the gate entirely and passed with a slot smaller
than the image.

The partition table itself is validated on every build (no overlaps,
everything inside the 4 MiB flash, equal OTA slots, ESP-IDF alignment
rules, required partitions present). A broken table fails the build
loudly instead of producing an image that only fails on hardware.

Fail-loud contract: if this file runs inside PlatformIO/SCons but the
environment cannot be obtained or used, the build FAILS. The gate must
never silently switch itself off. Importing it from unit tests (no
SCons/PlatformIO markers around) is the only mode where ``env`` is
None and nothing is registered.
"""
import csv
import os
import sys

FLASH_SIZE = 4 * 1024 * 1024          # both supported boards: 4 MB flash
PARTITION_TABLE_OFFSET = 0x8000       # ESP-IDF default
PARTITION_TABLE_SIZE = 0x1000         # table sector; first partition after it
APP_ALIGNMENT = 0x10000               # ESP-IDF: app partitions are 64 KiB aligned
DATA_ALIGNMENT = 0x1000               # ESP-IDF: data partitions are 4 KiB aligned


def _fail(message):
    raise SystemExit(f"check_firmware_size: FATAL: {message}")


def parse_partitions(table_path):
    """Parse partitions.csv into a list of dicts, failing loud on junk.

    Blank offsets are auto-computed the ESP-IDF way (next free address,
    aligned for the partition type) instead of shifting the columns.
    Sizes accept the ESP-IDF K/M suffixes as well as plain hex/dec.
    """
    partitions = []
    next_free = PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE
    with open(table_path, newline="") as fh:
        for lineno, row in enumerate(csv.reader(fh), 1):
            cells = [c.strip() for c in row]
            if not any(cells) or cells[0].startswith("#"):
                continue
            if len(cells) < 5:
                _fail(f"{table_path}:{lineno}: expected "
                      f"Name,Type,SubType,Offset,Size[,Flags], got {row!r}")
            name, ptype, subtype, offset_s, size_s = cells[:5]
            if not name or not ptype or not subtype:
                _fail(f"{table_path}:{lineno}: empty name/type/subtype "
                      f"in {row!r}")
            if ptype not in ("app", "data"):
                _fail(f"{table_path}:{lineno}: partition {name!r} has "
                      f"unknown type {ptype!r} (expected 'app' or 'data')")
            try:
                size = _parse_size(size_s)
            except ValueError:
                _fail(f"{table_path}:{lineno}: partition {name!r} has "
                      f"unparseable size {size_s!r}")
            alignment = APP_ALIGNMENT if ptype == "app" else DATA_ALIGNMENT
            if offset_s:
                try:
                    offset = int(offset_s, 0)
                except ValueError:
                    _fail(f"{table_path}:{lineno}: partition {name!r} has "
                          f"unparseable offset {offset_s!r}")
            else:
                offset = _align_up(next_free, alignment)
            partitions.append({
                "name": name, "type": ptype, "subtype": subtype,
                "offset": offset, "size": size, "lineno": lineno,
            })
            next_free = max(next_free, offset + size)
    if not partitions:
        _fail(f"{table_path}: no partitions found")
    return partitions


def _parse_size(text):
    text = text.strip()
    mult = 1
    if text[-1:] in ("K", "k"):
        mult, text = 1024, text[:-1]
    elif text[-1:] in ("M", "m"):
        mult, text = 1024 * 1024, text[:-1]
    return int(text, 0) * mult


def _align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def validate_partitions(table_path, flash_size=FLASH_SIZE,
                        require_complete=False):
    """Validate the layout; return the partition list or fail loud.

    Always checked: unique names, positive 4 KiB-multiple sizes,
    ESP-IDF offset alignment (app 64 KiB, data 4 KiB), no partition
    before the end of the partition table, no overlaps, everything
    inside the flash, and the OTA app slots present and equal-sized
    (an OTA image must fit whichever slot it lands in).

    With require_complete (the real build gate), also: nvs, otadata
    (exactly 0x2000, the ESP-IDF otadata size) and a filesystem data
    partition (spiffs/littlefs subtype) must exist, and both ota_0
    and ota_1 must be present.
    """
    partitions = parse_partitions(table_path)

    seen = {}
    for part in partitions:
        if part["name"] in seen:
            _fail(f"duplicate partition name {part['name']!r} "
                  f"(lines {seen[part['name']]} and {part['lineno']})")
        seen[part["name"]] = part["lineno"]
        if part["size"] <= 0:
            _fail(f"partition {part['name']!r} has non-positive size "
                  f"{part['size']}")
        if part["size"] % DATA_ALIGNMENT:
            _fail(f"partition {part['name']!r} size {part['size']:#x} is "
                  f"not a multiple of {DATA_ALIGNMENT:#x}")
        alignment = (APP_ALIGNMENT if part["type"] == "app"
                     else DATA_ALIGNMENT)
        if part["offset"] % alignment:
            _fail(f"partition {part['name']!r} offset "
                  f"{part['offset']:#x} is not {alignment:#x}-aligned "
                  f"for a {part['type']} partition")
        first_free = PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE
        if part["offset"] < first_free:
            _fail(f"partition {part['name']!r} offset "
                  f"{part['offset']:#x} overlaps the partition table "
                  f"({PARTITION_TABLE_OFFSET:#x}..{first_free:#x})")
        if part["offset"] + part["size"] > flash_size:
            _fail(f"partition {part['name']!r} ends at "
                  f"{part['offset'] + part['size']:#x}, beyond the "
                  f"{flash_size:#x} ({flash_size // (1024 * 1024)} MiB) "
                  f"flash")

    ordered = sorted(partitions, key=lambda p: p["offset"])
    for prev, cur in zip(ordered, ordered[1:]):
        if prev["offset"] + prev["size"] > cur["offset"]:
            _fail(f"partitions {prev['name']!r} "
                  f"({prev['offset']:#x}.."
                  f"{prev['offset'] + prev['size']:#x}) and "
                  f"{cur['name']!r} ({cur['offset']:#x}.."
                  f"{cur['offset'] + cur['size']:#x}) overlap")

    ota = [p for p in partitions
           if p["type"] == "app" and p["subtype"].startswith("ota_")]
    if not ota:
        _fail("no OTA app partition found")
    sizes = {p["size"] for p in ota}
    if len(sizes) != 1:
        detail = ", ".join(f"{p['name']}={p['size']:#x}" for p in ota)
        _fail(f"OTA app slots must all be the same size, got {detail}")

    if require_complete:
        subtypes = {(p["type"], p["subtype"]) for p in partitions}
        for needed in (("data", "nvs"), ("data", "ota"),
                       ("app", "ota_0"), ("app", "ota_1")):
            if needed not in subtypes:
                _fail(f"required {needed[0]}/{needed[1]} partition is "
                      f"missing from the table")
        if not ({"spiffs", "littlefs"}
                & {p["subtype"] for p in partitions if p["type"] == "data"}):
            _fail("no filesystem data partition (spiffs/littlefs "
                  "subtype) in the table")
        otadata = next(p for p in partitions
                       if p["type"] == "data" and p["subtype"] == "ota")
        if otadata["size"] != 0x2000:
            _fail(f"otadata partition {otadata['name']!r} must be "
                  f"exactly 0x2000 bytes, got {otadata['size']:#x}")

    return partitions


def app_slot_size(table_path):
    """Size of the (equal) OTA app slots, after layout validation."""
    partitions = validate_partitions(table_path)
    return next(p["size"] for p in partitions
                if p["type"] == "app" and p["subtype"].startswith("ota_"))


def check_image_size(size, slot):
    """Raise SystemExit if the image does not fit; return headroom."""
    if size <= 0:
        raise SystemExit(
            "check_firmware_size: FATAL: firmware.bin is empty — "
            "refusing to pass an empty image through the size gate.")
    if size > slot:
        raise SystemExit(
            f"FATAL: firmware.bin ({size} B) exceeds OTA app slot ({slot} B) "
            f"by {size - slot} B — shrink the image or grow the partition.")
    return slot - size


def _looks_like_platformio():
    """True when running under PlatformIO/SCons rather than unit tests."""
    if any(key.startswith("PLATFORMIO") for key in os.environ):
        return True
    if any(mod == "SCons" or mod.startswith("SCons.")
           for mod in sys.modules):
        return True
    argv0 = os.path.basename(sys.argv[0]) if sys.argv else ""
    return argv0 in ("pio", "platformio", "scons") or \
        argv0.startswith(("pio.", "platformio.", "scons."))


def _obtain_env():
    """Return the PlatformIO env, None in unit tests, else fail loud.

    Import is injected by SCons into this script's globals. If it is
    present but fails, or absent while PlatformIO/SCons markers say we
    are in a build, the gate is broken and the build must stop — a
    silently disabled gate is how an oversized C3 image shipped.
    """
    import_fn = globals().get("Import")
    if import_fn is None:
        if _looks_like_platformio():
            _fail("running under PlatformIO/SCons but SCons did not "
                  "provide Import(); refusing to build without the "
                  "firmware size gate")
        return None  # imported by unit tests
    try:
        import_fn("env")
    except Exception as exc:
        _fail(f"Import('env') failed ({exc!r}); refusing to build "
              f"without the firmware size gate")
    obtained = globals().get("env")
    if obtained is None:
        _fail("Import('env') did not provide an env; refusing to "
              "build without the firmware size gate")
    for attr in ("AddPostAction", "AlwaysBuild"):
        if not callable(getattr(obtained, attr, None)):
            _fail(f"PlatformIO env has no callable {attr}(); refusing "
                  f"to build without the firmware size gate")
    return obtained


env = _obtain_env()

if env is not None:
    def check_size(source, target, env):
        path = str(target[0])
        if not os.path.isfile(path):
            _fail(f"firmware image {path} does not exist")
        project_dir = env.get("PROJECT_DIR") if hasattr(env, "get") \
            else None
        if not project_dir:
            _fail("PlatformIO env has no PROJECT_DIR; cannot locate "
                  "partitions.csv for the size gate")
        table = os.path.join(project_dir, "partitions.csv")
        if not os.path.isfile(table):
            _fail(f"partition table {table} does not exist")
        # Full validation of the real table on every build, then size.
        partitions = validate_partitions(table, require_complete=True)
        slot = next(p["size"] for p in partitions
                    if p["type"] == "app"
                    and p["subtype"].startswith("ota_"))
        size = os.path.getsize(path)
        headroom = check_image_size(size, slot)
        print(f"firmware size gate: {size} bytes, OTA slot {slot} bytes, "
              f"headroom {headroom} bytes")

    env.AddPostAction("$BUILD_DIR/firmware.bin", check_size)
    # Always regenerate + re-check the image, even on incremental
    # builds where only partitions.csv changed.
    env.AlwaysBuild("$BUILD_DIR/firmware.bin")
