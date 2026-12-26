#!/usr/bin/env python3
"""Set the security patch level in an Android boot image header.

Usage: patch-header.py boot.img YYYY-MM
"""
import re
import struct
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: patch-header.py boot.img YYYY-MM")
    path, date = sys.argv[1], sys.argv[2]

    match = re.fullmatch(r"(\d{4})-(\d{2})", date)
    if not match:
        sys.exit("date must be YYYY-MM")
    year, month = int(match[1]), int(match[2])
    if not (2000 <= year <= 2127 and 1 <= month <= 12):
        sys.exit("date out of range")

    with open(path, "r+b") as f:
        header = f.read(48)
        if len(header) < 48 or header[:8] != b"ANDROID!":
            sys.exit(f"{path}: not an Android boot image")

        version = struct.unpack_from("<I", header, 40)[0]
        if version > 4:
            sys.exit(f"unsupported header version {version}")
        offset = 16 if version >= 3 else 44

        old = struct.unpack_from("<I", header, offset)[0]
        # upper 21 bits: OS version (kept), lower 11 bits: patch level
        new = (old & ~0x7FF) | ((year - 2000) << 4) | month
        f.seek(offset)
        f.write(struct.pack("<I", new))

    old_date = f"{2000 + ((old >> 4) & 0x7F)}-{old & 0xF:02d}" if old & 0x7FF else "unset"
    print(f"header v{version}: patch level {old_date} -> {date}")


if __name__ == "__main__":
    main()
