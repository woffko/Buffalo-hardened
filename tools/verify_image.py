#!/usr/bin/env python3
"""Check a hardened BS-MP20 image against the vendor image it was built from.

Usage: python -I verify_image.py VENDOR.flash PATCHED.flash MANIFEST.json [--code]

Independent of mkpatched.py's own bookkeeping where it can be:
 - the two files have the same length, magic, size field, board name, version;
 - both header checksums of the patched file are right;
 - every byte that differs lies in a range listed in the manifest (or in a
   checksum field), and every listed range really differs as stated;
 - every new pointer stored in .data points into the linked text range and
   sits in an area the start-up code relocates;
 - the new code holds no word that looks like an absolute flash address;
 - each branch in the new code goes where the manifest says;
 - the code is changed in two places only: the new code and the call to the
   length check.
With --code the new code is printed as disassembly (needs Capstone).
"""
import json
import struct
import sys
import zlib

sys.path.insert(0, __import__("os").path.dirname(__file__))
from mkpatched import dec_branch  # noqa: E402
from umimg import FLASH_BASE, Image  # noqa: E402


def main():
    args = [a for a in sys.argv[1:] if a != "--code"]
    show_code = "--code" in sys.argv
    vendor, patched = Image(args[0]), Image(args[1])
    man = json.load(open(args[2]))
    v, p = vendor.raw, patched.raw
    problems = []

    def need(cond, text):
        if not cond:
            problems.append(text)

    need(len(v) == len(p), "file length differs")
    need(p[:4] == b"UMHD" and p[4:16] == v[4:16], "magic or size field changed")
    need(p[0x14:0x30] == v[0x14:0x30], "board name area changed")
    need(p[0x34:0x40] == v[0x34:0x40], "version or generation bytes changed")
    body = p[0x40:0x40 + int(p[4:12], 16)]
    need(struct.unpack("<I", p[0x30:0x34])[0] == zlib.crc32(body) & 0xFFFFFFFF, "CRC-32 is wrong")
    need(p[0x10:0x14] == b"%04X" % (sum(body[0::50]) & 0xFFFF), "16-bit sum is wrong")

    allowed = set(range(0x10, 0x14)) | set(range(0x30, 0x34))
    for c in man["changes"]:
        off = patched.off(c["address"])
        old, new = bytes.fromhex(c["old"]), bytes.fromhex(c["new"])
        need(v[off:off + len(old)] == old, "%#x: vendor bytes are not as listed" % c["address"])
        need(p[off:off + len(new)] == new, "%#x: patched bytes are not as listed" % c["address"])
        allowed |= set(range(off, off + len(new)))
    stray = [i for i in range(len(v)) if v[i] != p[i] and i not in allowed]
    need(not stray, "%d differing bytes outside the listed changes (first at %#x)"
         % (len(stray), stray[0] if stray else 0))
    differing = sum(1 for i in range(len(v)) if v[i] != p[i])

    # pointers and relocation areas (start-up code: three areas, values in [text start, .data load address])
    pool = struct.unpack_from("<12I", p, 0x3E0)
    lma, got_lo, got_hi = pool[1], pool[3], pool[4]
    areas = [(pool[5], pool[6]), (got_lo, got_hi), (pool[7], pool[8])]
    text_lo, text_hi = FLASH_BASE + 0x40, lma
    for c in man["changes"]:
        a = c["address"]
        if a >= FLASH_BASE or len(c["new"]) != 8:
            continue
        val = struct.unpack("<I", bytes.fromhex(c["new"]))[0]
        if val >= FLASH_BASE:
            need(text_lo <= val <= text_hi, "%#x: new pointer %#x is outside the text" % (a, val))
            need(any(lo <= a < hi for lo, hi in areas), "%#x: new pointer is not in a relocated area" % a)
        else:
            need(not text_lo <= val <= text_hi, "%#x: new value %#x would be relocated" % (a, val))

    cave, end = man["cave"], man["cave_end"]
    code = p[cave - FLASH_BASE:end - FLASH_BASE]
    code_end = man["cookie_format"] - cave          # strings follow the code
    for i in range(0, code_end - 3, 4):
        w = struct.unpack_from("<I", code, i)[0]
        need(not (FLASH_BASE <= w < FLASH_BASE + 0x300000), "new code holds an absolute address at +%#x" % i)

    def branch(at):
        return dec_branch(code[at - cave:at - cave + 4], at)

    g = man["guard"]
    need(branch(g + 8) == ("bl", man["strlen"]), "length check does not call strlen")
    need(branch(g + 20) == ("bl", man["strcpy"]), "length check does not call strcpy")
    site = man["query_copy_site"] - FLASH_BASE
    need(dec_branch(p[site:site + 4], man["query_copy_site"]) == ("bl", g), "query copy does not call the length check")
    for name, w in man["wrappers"].items():
        need(branch(w["wrapper"] + 10) == ("b", w["original"]), "%s: wrapper does not reach the original handler" % name)
        need(branch(w["wrapper"] + 14) == ("b", man["page_handler"]), "%s: wrapper does not reach the page handler" % name)
    fmt = code[man["cookie_format"] - cave:].split(b"\0")[0]
    need(fmt == b"Set-Cookie: %s=%s; path=/; SameSite=Strict", "cookie format string is %r" % fmt)
    need(fmt.count(b"%") == 2, "cookie format string must keep exactly two conversions")

    # The only changes in the code are the new code itself and the call to
    # the length check.
    in_code = sorted(c["address"] for c in man["changes"] if c["address"] >= FLASH_BASE)
    need(in_code == sorted([cave, man["query_copy_site"]]),
         "code is changed in places other than the new code and the call to the length check")

    print("%s: %d bytes differ from %s (%d listed changes + checksums)"
          % (args[1], differing, args[0], len(man["changes"])))
    if show_code:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        for ins in md.disasm(code[:code_end], cave):
            print("  %08x: %-10s %-6s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        for s in code[code_end:].split(b"\0"):
            if s:
                print("  string: %r" % s.decode("latin1"))
    for t in problems:
        print("PROBLEM: " + t)
    print("verify: %s" % ("OK" if not problems else "%d problems" % len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
