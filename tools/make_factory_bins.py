#!/usr/bin/env python3
"""Build the factory (full-flash) images + SHA256SUMS for a release.

A factory image is one file flashed at offset 0 by the browser
installer / esptool: bootloader + partition table + boot_app0 + app,
padded with 0xFF (erased flash) between the parts. Offsets:

    part             ESP32     ESP32-C3   source
    bootloader       0x1000    0x0        .pio/build/<env>/bootloader.bin
    partition table  0x8000    0x8000     .pio/build/<env>/partitions.bin
    boot_app0        otadata   otadata    framework tools/partitions/
                     offset    offset     boot_app0.bin (0xe000 today)
    app (firmware)   ota_0     ota_0      .pio/build/<env>/firmware.bin
                     offset    offset     (0x10000 today)

The otadata/app offsets are read from partitions.csv (validated by
tools/check_firmware_size.py), never hardcoded here, so a partition
change cannot silently produce a factory image with a stale layout.
The bootloader offset is a chip property (ESP32 ROM loads it at
0x1000, ESP32-C3 at 0x0), not a partition property.

Every part is checked before anything is written: files exist and
are non-empty, bootloader/app start with the ESP image magic 0xE9,
the partition table starts with 0xAA50, each part fits before the
next part / inside its partition, and the app fits the OTA slot.
Any failure aborts loudly with no output written (previous files
untouched; writes are atomic via temp file + os.replace).

Usage (after `pio run -e esp32dev -e esp32-c3`):
  python3 tools/make_factory_bins.py --version 1.1.1
      -> docs/firmware/XoAds-v1.1.1-ESP32-factory.bin
         docs/firmware/XoAds-v1.1.1-ESP32-C3-factory.bin
         docs/SHA256SUMS.txt   (paths relative to docs/)
  Add --update-manifest to also point docs/manifest.json (name,
  version, both factory paths) at the new images. That is the
  publishing step: without it the website installer keeps flashing
  whatever manifest.json already references.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PARTITION_TABLE_OFFSET = 0x8000
ESP_IMAGE_MAGIC = 0xE9
PARTITION_TABLE_MAGIC = b"\xaa\x50"

# chip key -> (PlatformIO env, manifest chipFamily, file label,
#              bootloader offset)
CHIPS = {
    "esp32": ("esp32dev", "ESP32", "ESP32", 0x1000),
    "esp32c3": ("esp32-c3", "ESP32-C3", "ESP32-C3", 0x0),
}

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _load_gate():
    """Import the sibling size gate for partition validation."""
    try:
        import check_firmware_size  # noqa: F401  (tools/ on sys.path)
        return check_firmware_size
    except ImportError:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "check_firmware_size.py")
        spec = importlib.util.spec_from_file_location(
            "check_firmware_size", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


gate = _load_gate()


class FactoryError(Exception):
    """Any problem that must abort the release build, loudly."""


def _read_part(path, what):
    if not os.path.isfile(path):
        raise FactoryError(f"{what} not found: {path} "
                           f"(build first: pio run)")
    with open(path, "rb") as fh:
        data = fh.read()
    if not data:
        raise FactoryError(f"{what} is empty: {path}")
    return data


def find_boot_app0(explicit=None, build_dir=None):
    """Locate boot_app0.bin: explicit path, build dir, PlatformIO pkgs."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    if build_dir:
        candidates.append(os.path.join(build_dir, "boot_app0.bin"))
    pio_home = os.environ.get("PLATFORMIO_CORE_DIR") or os.path.join(
        os.path.expanduser("~"), ".platformio")
    candidates.append(os.path.join(
        pio_home, "packages", "framework-arduinoespressif32",
        "tools", "partitions", "boot_app0.bin"))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    raise FactoryError(
        "boot_app0.bin not found; looked in: " + ", ".join(candidates)
        + " (pass --boot-app0 PATH)")


def merge_parts(parts):
    """Merge [(offset, bytes, what), ...] into one 0xFF-padded image.

    Fails on overlaps or negative offsets. The image ends at the end
    of the last part (not padded to the full flash size).
    """
    image = bytearray()
    placed = []
    for offset, data, what in sorted(parts, key=lambda p: p[0]):
        if offset < 0:
            raise FactoryError(f"{what}: negative offset {offset:#x}")
        if not data:
            raise FactoryError(f"{what}: empty part")
        for other_off, other_end, other_what in placed:
            if offset < other_end and other_off < offset + len(data):
                raise FactoryError(
                    f"{what} at {offset:#x}..{offset + len(data):#x} "
                    f"overlaps {other_what} at "
                    f"{other_off:#x}..{other_end:#x}")
        if len(image) < offset:
            image.extend(b"\xff" * (offset - len(image)))
        image[offset:offset + len(data)] = data
        placed.append((offset, offset + len(data), what))
    return bytes(image)


def build_factory_image(chip, build_dir, partitions, boot_app0_path):
    """Assemble one chip's factory image from its PlatformIO build."""
    if chip not in CHIPS:
        raise FactoryError(f"unknown chip {chip!r}; "
                           f"expected one of {sorted(CHIPS)}")
    _env, _family, _label, bootloader_offset = CHIPS[chip]
    by_subtype = {(p["type"], p["subtype"]): p for p in partitions}
    otadata = by_subtype[("data", "ota")]
    app0 = by_subtype[("app", "ota_0")]

    bootloader = _read_part(os.path.join(build_dir, "bootloader.bin"),
                            f"{chip} bootloader")
    table = _read_part(os.path.join(build_dir, "partitions.bin"),
                       f"{chip} partition table")
    boot_app0 = _read_part(boot_app0_path, "boot_app0")
    app = _read_part(os.path.join(build_dir, "firmware.bin"),
                     f"{chip} firmware")

    if bootloader[0] != ESP_IMAGE_MAGIC:
        raise FactoryError(
            f"{chip} bootloader does not start with ESP image magic "
            f"0xE9 (got {bootloader[0]:#04x}); wrong file?")
    if app[0] != ESP_IMAGE_MAGIC:
        raise FactoryError(
            f"{chip} firmware does not start with ESP image magic "
            f"0xE9 (got {app[0]:#04x}); wrong file?")
    if table[:2] != PARTITION_TABLE_MAGIC:
        raise FactoryError(
            f"{chip} partition table does not start with magic "
            f"0xAA50 (got {table[:2].hex()}); wrong file?")
    if bootloader_offset + len(bootloader) > PARTITION_TABLE_OFFSET:
        raise FactoryError(
            f"{chip} bootloader ({len(bootloader)} B at "
            f"{bootloader_offset:#x}) overruns the partition table "
            f"at {PARTITION_TABLE_OFFSET:#x}")
    first_partition = min(p["offset"] for p in partitions)
    if PARTITION_TABLE_OFFSET + len(table) > first_partition:
        raise FactoryError(
            f"{chip} partition table ({len(table)} B at "
            f"{PARTITION_TABLE_OFFSET:#x}) overruns the first "
            f"partition at {first_partition:#x}")
    if len(boot_app0) > otadata["size"]:
        raise FactoryError(
            f"boot_app0 ({len(boot_app0)} B) does not fit the "
            f"otadata partition ({otadata['size']} B)")
    if len(app) > app0["size"]:
        raise FactoryError(
            f"{chip} firmware ({len(app)} B) exceeds the OTA app "
            f"slot ({app0['size']} B) by {len(app) - app0['size']} B")

    return merge_parts([
        (bootloader_offset, bootloader, f"{chip} bootloader"),
        (PARTITION_TABLE_OFFSET, table, f"{chip} partition table"),
        (otadata["offset"], boot_app0, "boot_app0"),
        (app0["offset"], app, f"{chip} firmware"),
    ])


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def write_atomic(path, data):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".factory-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", required=True,
                    help="release version, e.g. 1.1.1 (no leading v)")
    ap.add_argument("--root", default=ROOT,
                    help="repo root (default: parent of tools/)")
    ap.add_argument("--build-dir", default=None,
                    help="PlatformIO build root "
                         "(default: <root>/.pio/build)")
    ap.add_argument("--partitions", default=None,
                    help="partitions.csv (default: <root>/partitions.csv)")
    ap.add_argument("--boot-app0", default=None,
                    help="path to boot_app0.bin (default: search the "
                         "build dir and PlatformIO packages)")
    ap.add_argument("--out-dir", default=None,
                    help="firmware output dir "
                         "(default: <root>/docs/firmware)")
    ap.add_argument("--sums", default=None,
                    help="SHA256SUMS.txt path "
                         "(default: <root>/docs/SHA256SUMS.txt); paths "
                         "inside are relative to its directory")
    ap.add_argument("--update-manifest", action="store_true",
                    help="also point docs/manifest.json at the new "
                         "images (the publishing step)")
    ap.add_argument("--manifest", default=None,
                    help="manifest.json path "
                         "(default: <root>/docs/manifest.json)")
    args = ap.parse_args(argv)

    if not _VERSION_RE.match(args.version):
        print(f"error: --version must look like 1.1.1, "
              f"got {args.version!r}", file=sys.stderr)
        return 2

    root = os.path.abspath(args.root)
    build_root = args.build_dir or os.path.join(root, ".pio", "build")
    table_path = args.partitions or os.path.join(root, "partitions.csv")
    out_dir = args.out_dir or os.path.join(root, "docs", "firmware")
    sums_path = args.sums or os.path.join(root, "docs", "SHA256SUMS.txt")
    manifest_path = args.manifest or os.path.join(
        root, "docs", "manifest.json")

    try:
        # Full layout validation first: a broken table must not
        # produce factory images at all. SystemExit from the gate is
        # already loud; let it propagate.
        partitions = gate.validate_partitions(table_path,
                                              require_complete=True)
        boot_app0_path = find_boot_app0(args.boot_app0)
        images = {}   # chip -> (filename, bytes)
        for chip, (env_name, _family, label, _off) in CHIPS.items():
            build_dir = os.path.join(build_root, env_name)
            image = build_factory_image(chip, build_dir, partitions,
                                        boot_app0_path)
            filename = f"XoAds-v{args.version}-{label}-factory.bin"
            images[chip] = (filename, image)
    except FactoryError as exc:
        print(f"error: {exc}\nAborting; no output written.",
              file=sys.stderr)
        return 1

    # Everything validated and assembled in memory; only now write.
    sums_dir = os.path.dirname(os.path.abspath(sums_path))
    sums_lines = [
        f"# Xô Ads v{args.version} factory images — verify with:",
        "#   sha256sum -c SHA256SUMS.txt        (Linux/macOS, in docs/)",
        "#   certutil -hashfile <file> SHA256   (Windows, compare by eye)",
    ]
    for chip in sorted(images):
        filename, image = images[chip]
        out_path = os.path.join(out_dir, filename)
        write_atomic(out_path, image)
        rel = os.path.relpath(out_path, sums_dir).replace(os.sep, "/")
        sums_lines.append(f"{sha256_hex(image)}  {rel}")
        print(f"{out_path}: {len(image)} bytes")
        print(f"  sha256 {sha256_hex(image)}")
    write_atomic(sums_path,
                 ("\n".join(sums_lines) + "\n").encode("utf-8"))
    print(f"{sums_path}: {len(images)} hashes")

    if args.update_manifest:
        manifest = {
            "name": "Xô Ads",
            "version": args.version,
            "new_install_prompt_erase": True,
            "builds": [
                {
                    "chipFamily": CHIPS[chip][1],
                    "parts": [{
                        "path": "firmware/" + images[chip][0],
                        "offset": 0,
                    }],
                }
                for chip in ("esp32", "esp32c3")
            ],
        }
        write_atomic(manifest_path,
                     (json.dumps(manifest, indent=2, ensure_ascii=False)
                      + "\n").encode("utf-8"))
        print(f"{manifest_path}: version {args.version} "
              f"(installer now flashes these images)")
    else:
        print("manifest.json untouched (pass --update-manifest to "
              "publish these images in the web installer)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
