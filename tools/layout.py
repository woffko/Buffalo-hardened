#!/usr/bin/env python3
"""Work out the memory layout of a Broadcom UM (UMHD) firmware image.

Usage: python3 -I layout.py IMAGE
Prints the header fields, tests candidate checksum algorithms and votes for
the load base by matching 32-bit pointers against string start offsets.
"""
import re
import struct
import sys
from collections import Counter


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    print("file size      : 0x%x (%d)" % (len(data), len(data)))
    print("magic          :", data[0:4])
    print("size field     :", data[4:12], "->", int(data[4:12], 16))
    print("field @0x0c    :", data[12:16])
    print("checksum field :", data[16:20])
    print("board          :", data[20:0x30].rstrip(b"\0"))
    print("word @0x30     : 0x%08x" % struct.unpack_from("<I", data, 0x30)[0])
    print("version        :", data[0x34:0x3C])

    body = data[0x40:]
    want = int(data[16:20], 16)
    s8 = sum(body) & 0xFFFF
    words_le = struct.unpack("<%dH" % (len(body) // 2), body[: len(body) // 2 * 2])
    words_be = struct.unpack(">%dH" % (len(body) // 2), body[: len(body) // 2 * 2])
    s16le = sum(words_le)
    s16be = sum(words_be)

    def fold(v):
        while v >> 16:
            v = (v & 0xFFFF) + (v >> 16)
        return v

    cands = {
        "sum8": s8,
        "~sum8": (~s8) & 0xFFFF,
        "-sum8": (-s8) & 0xFFFF,
        "sum16le": s16le & 0xFFFF,
        "sum16be": s16be & 0xFFFF,
        "inet_le": (~fold(s16le)) & 0xFFFF,
        "inet_be": (~fold(s16be)) & 0xFFFF,
        "fold_le": fold(s16le),
        "fold_be": fold(s16be),
    }
    print("checksum wanted: 0x%04x" % want)
    for name, val in cands.items():
        print("  %-8s 0x%04x %s" % (name, val, "<== match" if val == want else ""))

    # Vote for the load base: pointer value minus string file offset.
    starts = set()
    for m in re.finditer(rb"(?<=\x00)[\x20-\x7e]{6,}\x00", data):
        starts.add(m.start())
    votes = Counter()
    for off in range(0, len(data) - 3, 4):
        (v,) = struct.unpack_from("<I", data, off)
        if 0xF0000000 <= v < 0xF0400000:
            for base in (0xF0100000, 0xF0100000 - 0x40, 0xF0000000, 0xF00FFFC0 + 0x80):
                if (v - base) in starts:
                    votes[base] += 1
    print("load base votes (pointer -> string start):")
    for base, n in votes.most_common():
        print("  base 0x%08x : %d" % (base, n))


if __name__ == "__main__":
    main()
