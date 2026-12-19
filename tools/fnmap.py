#!/usr/bin/env python3
"""Carry function and variable addresses from one firmware build to another.

Usage: python3 -I fnmap.py BASE.flash BASE_DECOMP.c NAMES.json OTHER.flash OUT.json

NAMES.json holds {"functions": {name: address}, "globals": {name: address}}
for the base image.  BASE_DECOMP.c is the pseudocode dump of the base image;
only its "//==== FUNC <addr> <name> size=<n>" lines are used, as the list of
function boundaries.

Both builds come from the same sources and compiler, so a function body is
the same apart from branch displacements.  A function is found in the other
image by its bytes with BL/B.W instructions wildcarded.  If that is not
unique (small functions), it is found as the target of the same BL inside a
caller that could be mapped.  A variable is found through the same literal
(a GOT slot offset, or an offset from the GOT base) inside a mapped function
that loads its address.
"""
import json
import re
import struct
import sys

sys.path.insert(0, __import__("os").path.dirname(__file__))
from mkpatched import dec_branch  # noqa: E402
from umimg import FLASH_BASE, Image  # noqa: E402


class Mapper:
    def __init__(self, base_path, decomp_path, other_path):
        self.base = Image(base_path)
        self.other = Image(other_path)
        self.funcs = []
        for line in open(decomp_path, encoding="utf-8", errors="replace"):
            if line.startswith("//==== FUNC "):
                parts = line.split()
                self.funcs.append((int(parts[2], 16), int(parts[4].split("=")[1])))
        self.funcs.sort()
        self.cache = {}
        self.callers = None

    def containing(self, addr):
        lo, hi = 0, len(self.funcs)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.funcs[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        start, size = self.funcs[lo - 1]
        return (start, size) if addr < start + size else None

    def owner(self, addr):
        """The function whose code or literal pool holds addr.

        The size in the dump does not include the literal pool that follows
        the code, so take the last function that starts at or before addr.
        """
        lo, hi = 0, len(self.funcs)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.funcs[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        return self.funcs[lo - 1] if lo else None

    def size_of(self, addr):
        f = self.containing(addr)
        return f[1] if f and f[0] == addr else None

    def signature(self, addr, length):
        """Regex for the bytes at addr with BL/B.W words wildcarded."""
        raw = self.base.raw
        off = addr - FLASH_BASE
        out = []
        i = 0
        while i < length:
            if i + 4 <= length and dec_branch(raw[off + i:off + i + 4], addr + i):
                out.append(b".{4}")
                i += 4
            else:
                out.append(re.escape(raw[off + i:off + i + 2]))
                i += 2
        return re.compile(b"".join(out), re.S)

    def by_signature(self, addr):
        size = self.size_of(addr)
        if not size or size < 24:
            return None
        text = self.other.raw[:self.other.data_off]
        for length in (48, 96, 192, 384):
            length = min(length, size & ~1)
            hits = [m.start() for m in self.signature(addr, length).finditer(text)
                    if m.start() % 2 == 0]
            if len(hits) == 1:
                return FLASH_BASE + hits[0]
            if not hits or length == size & ~1:
                return None
        return None

    def build_callers(self):
        self.callers = {}
        raw = self.base.raw
        for off in range(0x40, self.base.data_off - 3, 2):
            d = dec_branch(raw[off:off + 4], FLASH_BASE + off)
            if d and d[0] == "bl":
                self.callers.setdefault(d[1], []).append(FLASH_BASE + off)

    def function(self, addr, seen=()):
        if addr in self.cache:
            return self.cache[addr]
        found = self.by_signature(addr)
        if found is None and addr not in seen:
            if self.callers is None:
                self.build_callers()
            for site in self.callers.get(addr, []):
                f = self.containing(site)
                if not f or f[0] in seen:
                    continue
                m = self.function(f[0], seen + (addr,))
                if m is None:
                    continue
                o = m + (site - f[0]) - FLASH_BASE
                d = dec_branch(self.other.raw[o:o + 4], FLASH_BASE + o)
                if d and d[0] == "bl":
                    found = d[1]
                    break
        self.cache[addr] = found
        return found

    def variable(self, addr):
        base = self.base
        for slot, value in base.got():
            if value != addr:
                continue
            lit = slot - base.got_vma
            for where in base.find_u32(lit):
                if where < FLASH_BASE:
                    continue
                f = self.owner(where)
                if not f:
                    continue
                m = self.function(f[0])
                if m is None:
                    continue
                o = m + (where - f[0]) - FLASH_BASE
                other_lit = struct.unpack_from("<I", self.other.raw, o)[0]
                v = self.other.u32(self.other.got_vma + other_lit)
                if v is not None:
                    return v
        # File-local variables are addressed as an offset from the GOT base
        # (no GOT slot): the literal is "address - GOT base".
        lit = (addr - base.got_vma) & 0xFFFFFFFF
        for where in base.find_u32(lit):
            if where < FLASH_BASE:
                continue
            f = self.owner(where)
            if not f:
                continue
            m = self.function(f[0])
            if m is None:
                continue
            o = m + (where - f[0]) - FLASH_BASE
            other_lit = struct.unpack_from("<I", self.other.raw, o)[0]
            return (other_lit + self.other.got_vma) & 0xFFFFFFFF
        return None


def main():
    if len(sys.argv) != 6:
        raise SystemExit(__doc__)
    base, decomp, names, other, out = sys.argv[1:]
    m = Mapper(base, decomp, other)
    src = json.load(open(names))
    res = {"functions": {}, "globals": {}}
    missing = []
    for name, addr in src["functions"].items():
        v = m.function(int(addr, 16) if isinstance(addr, str) else addr)
        if v is None:
            missing.append(name)
        else:
            res["functions"][name] = "%#x" % v
    for name, addr in src["globals"].items():
        v = m.variable(int(addr, 16) if isinstance(addr, str) else addr)
        if v is None:
            missing.append(name)
        else:
            res["globals"][name] = "%#x" % v
    if missing:
        raise SystemExit("fnmap: could not map: " + ", ".join(missing))
    json.dump(res, open(out, "w"), indent=1)
    print("mapped %d functions and %d variables -> %s"
          % (len(res["functions"]), len(res["globals"]), out))


if __name__ == "__main__":
    main()
