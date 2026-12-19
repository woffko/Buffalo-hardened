#!/usr/bin/env python3
"""Helpers to read a Broadcom UM (UMHD) firmware image by run-time address."""
import struct

FLASH_BASE = 0xF0100000
POOL = 0x3E4


class Image:
    def __init__(self, path):
        self.raw = open(path, "rb").read()
        lma, self.data_vma, self.got_vma, self.got_end = struct.unpack_from(
            "<IIII", self.raw, POOL)
        self.data_off = lma - FLASH_BASE
        self.flash_end = FLASH_BASE + len(self.raw)

    def off(self, addr):
        """Image offset of a run-time address, or None."""
        if FLASH_BASE <= addr < self.flash_end:
            return addr - FLASH_BASE
        if self.data_vma <= addr < self.got_end:
            return self.data_off + (addr - self.data_vma)
        return None

    def u32(self, addr):
        o = self.off(addr)
        if o is None or o + 4 > len(self.raw):
            return None
        return struct.unpack_from("<I", self.raw, o)[0]

    def cstr(self, addr, limit=200):
        o = self.off(addr)
        if o is None:
            return None
        end = self.raw.find(b"\0", o, o + limit)
        if end < 0:
            end = o + limit
        s = self.raw[o:end]
        if not s or any(b < 9 or (13 < b < 32) or b > 126 for b in s):
            return None
        return s.decode("ascii")

    def find_str(self, text):
        """Run-time addresses where the NUL-terminated string occurs."""
        needle = text.encode() + b"\0"
        out = []
        pos = 0
        while True:
            pos = self.raw.find(needle, pos)
            if pos < 0:
                return out
            if pos == 0 or self.raw[pos - 1] == 0:
                out.append(self.addr_of(pos))
            pos += 1

    def addr_of(self, offset):
        if offset >= self.data_off:
            return self.data_vma + (offset - self.data_off)
        return FLASH_BASE + offset

    def find_u32(self, value):
        """Run-time addresses of aligned words equal to value."""
        needle = struct.pack("<I", value)
        out = []
        pos = 0
        while True:
            pos = self.raw.find(needle, pos)
            if pos < 0:
                return out
            if pos % 4 == 0:
                out.append(self.addr_of(pos))
            pos += 1

    def got(self):
        """List of (got address, value)."""
        return [(a, self.u32(a)) for a in range(self.got_vma, self.got_end, 4)]
