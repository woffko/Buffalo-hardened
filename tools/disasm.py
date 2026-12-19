#!/usr/bin/env python3
"""Disassemble part of a Broadcom UM (UMHD) firmware image by run-time address.

Usage: python disasm.py IMAGE ADDR [COUNT] [--arm] [--bytes N]

ADDR is a run-time address (flash, 0xF01xxxxx).  Thumb is the default.
Words that the code loads through a PC-relative literal are shown resolved;
values that are offsets from the GOT base (r9) are shown as GOT slots too.
Needs Capstone (use the project's .venv).
"""
import struct
import sys

import capstone

sys.path.insert(0, __import__("os").path.dirname(__file__))
from umimg import FLASH_BASE, Image  # noqa: E402


def main():
    args = sys.argv[1:]
    arm = "--arm" in args
    if arm:
        args.remove("--arm")
    nbytes = None
    if "--bytes" in args:
        i = args.index("--bytes")
        nbytes = int(args[i + 1], 0)
        del args[i:i + 2]
    img = Image(args[0])
    addr = int(args[1], 16) & ~1
    count = int(args[2], 0) if len(args) > 2 else 40
    md = capstone.Cs(capstone.CS_ARCH_ARM,
                     capstone.CS_MODE_ARM if arm else capstone.CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    off = addr - FLASH_BASE
    size = nbytes if nbytes is not None else count * 4 + 8
    n = 0
    for ins in md.disasm(img.raw[off:off + size], addr):
        note = ""
        if ins.id != 0 and ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            try:
                disp = ins.operands[1].mem.disp
                lit = ((ins.address + (8 if arm else 4)) & ~3) + disp
                val = img.u32(lit)
                if val is not None:
                    note = "  ; =0x%08x" % val
                    s = img.cstr(val)
                    if s:
                        note += " %r" % s[:50]
                    slot = img.got_vma + val
                    if val < 0x10000 and img.got_vma <= slot < img.got_end:
                        gv = img.u32(slot)
                        note += "  [got+0x%x -> 0x%08x" % (val, gv)
                        gs = img.cstr(gv) if gv is not None else None
                        note += (" %r]" % gs[:50]) if gs else "]"
            except (IndexError, struct.error):
                pass
        print("%08x: %-12s %-8s %s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic,
                                         ins.op_str, note))
        n += 1
        if nbytes is None and n >= count:
            break


if __name__ == "__main__":
    main()
