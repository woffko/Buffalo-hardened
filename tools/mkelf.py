#!/usr/bin/env python3
"""Wrap a raw Broadcom UM (UMHD) firmware image in an ELF32 ARM container.

The image executes in place from flash at 0xF0100000. Its start-up code copies
the initialised data from the end of the image to RAM at 0x00040000, then the
global offset table (GOT) right behind it, and clears the BSS that follows.
The code is position independent: register r9 holds the GOT address and every
string or global is reached through it. The ELF describes that layout, with
the GOT as a read-only segment so a decompiler folds the loads into constants.

Usage: python3 -I mkelf.py IMAGE OUTPUT.elf
"""
import struct
import sys

FLASH_BASE = 0xF0100000
ENTRY = 0xF0100200  # target of the reset vector at image offset 0x40
POOL = 0x3E4  # start-up literal pool: data LMA, data VMA, GOT VMA, GOT end
BSS_END_OFF = 0x40C


def main():
    src, dst = sys.argv[1], sys.argv[2]
    img = open(src, "rb").read()

    data_lma, data_vma, data_end, got_end = struct.unpack_from("<IIII", img, POOL)
    (bss_end,) = struct.unpack_from("<I", img, BSS_END_OFF)
    data_off = data_lma - FLASH_BASE
    data_size = data_end - data_vma
    if not (0 < data_off < len(img) and data_off + data_size <= len(img)):
        raise SystemExit("unexpected data section: lma=%#x size=%#x" % (data_lma, data_size))
    got_size = got_end - data_end
    if data_off + data_size + got_size != len(img):
        raise SystemExit("data + GOT do not end at the image end")
    if not got_end <= bss_end < data_vma + 0x100000:
        raise SystemExit("unexpected bss end %#x" % bss_end)

    ehsize, phentsize, phnum = 52, 32, 4
    hdr_len = ehsize + phentsize * phnum
    pad = (-hdr_len) % 0x1000
    text_fileoff = hdr_len + pad
    data_fileoff = text_fileoff + data_off

    ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,  # ET_EXEC
        40,  # EM_ARM
        1,
        ENTRY,
        ehsize,  # e_phoff
        0,  # e_shoff
        0x05000200,  # EABI5, soft float
        ehsize,
        phentsize,
        phnum,
        0,
        0,
        0,
    )
    # PT_LOAD: type, offset, vaddr, paddr, filesz, memsz, flags, align
    ph_text = struct.pack("<IIIIIIII", 1, text_fileoff, FLASH_BASE, FLASH_BASE,
                          len(img), len(img), 5, 0x1000)
    ph_data = struct.pack("<IIIIIIII", 1, data_fileoff, data_vma, data_lma,
                          data_size, data_size, 7, 4)
    ph_got = struct.pack("<IIIIIIII", 1, data_fileoff + data_size, data_end,
                         data_lma + data_size, got_size, got_size, 4, 4)
    ph_bss = struct.pack("<IIIIIIII", 1, data_fileoff + data_size + got_size,
                         got_end, got_end, 0, bss_end - got_end, 6, 4)
    with open(dst, "wb") as out:
        out.write(ehdr + ph_text + ph_data + ph_got + ph_bss + b"\0" * pad + img)

    print("flash  : %#010x..%#010x" % (FLASH_BASE, FLASH_BASE + len(img)))
    print("data   : %#010x..%#010x (image offset %#x)" % (data_vma, data_end, data_off))
    print("got    : %#010x..%#010x (%d entries)" % (data_end, got_end, got_size // 4))
    print("bss    : %#010x..%#010x" % (got_end, bss_end))


if __name__ == "__main__":
    main()
