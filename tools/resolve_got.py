#!/usr/bin/env python3
"""Replace GOT loads in the Ghidra pseudocode dump by what they point at.

The firmware reaches every string and global through the GOT (register r9).
The decompiler prints such a load as
    *(type *)((int)&LAB_<got> + DAT_<pool word address>)
This script reads the pool word and the GOT entry from the image and writes
the string literal, FUN_<addr> or g_<ram addr> instead.

Usage: python3 -I resolve_got.py IMAGE DECOMP_IN DECOMP_OUT
"""
import re
import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from umimg import Image  # noqa: E402

CODE = ((0xF0100200, 0xF016B200), (0xF01E3900, 0xF024AF2C))


def main():
    img = Image(sys.argv[1])
    text = open(sys.argv[2], encoding="utf-8", errors="replace").read()
    pat = re.compile(
        r"\*\([A-Za-z_0-9 ]+?\*+\)\(\(int\)&LAB_%08x \+ DAT_([0-9a-f]{8})\)" % img.got_vma)
    stats = {"string": 0, "func": 0, "ram": 0, "other": 0, "bad": 0}

    def repl(m):
        word = img.u32(int(m.group(1), 16))
        if word is None:
            stats["bad"] += 1
            return m.group(0)
        slot = (img.got_vma + struct.unpack("<i", struct.pack("<I", word))[0]) & 0xFFFFFFFF
        if not img.got_vma <= slot < img.got_end:
            stats["bad"] += 1
            return m.group(0)
        tgt = img.u32(slot)
        if tgt & 1 and any(lo <= tgt - 1 < hi for lo, hi in CODE):
            stats["func"] += 1
            return "FUN_%08x" % (tgt - 1)
        if 0xF0100000 <= tgt < img.flash_end:
            s = img.cstr(tgt, 400)
            if s is not None and len(s) >= 1:
                stats["string"] += 1
                s = s.replace("\\", "\\\\").replace('"', '\\"')
                s = s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
                if len(s) > 90:
                    s = s[:90] + "..."
                return '"%s"' % s
            stats["other"] += 1
            return "ro_%08x" % tgt
        if img.data_vma <= tgt < 0x60000:
            stats["ram"] += 1
            return "g_%05x" % tgt
        stats["other"] += 1
        return "abs_%08x" % tgt

    out = pat.sub(repl, text)
    open(sys.argv[3], "w", encoding="utf-8").write(out)
    print(stats, "unresolved left:", out.count("LAB_%08x" % img.got_vma))


if __name__ == "__main__":
    main()
