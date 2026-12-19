#!/usr/bin/env python3
"""Build a hardened BS-MP20 (BS-MP2008/2012) firmware image from a vendor image.

Usage: python3 -I mkpatched.py VENDOR.flash OUT.flash [--manifest OUT.json]

The vendor image is a Broadcom UM image: a 0x40-byte "UMHD" header, then raw
ARM/Thumb code that runs in place.  It has two checksums and no signature.
The same image must run from either firmware partition (0xF0100000 or
0xF0280000): the start-up code adds the load offset to every word of the
pointer areas in .data whose value lies inside the linked text range.  So new
code must use PC-relative branches only, and new pointers placed in .data
must point into the text range, as the vendor's own pointers do.

Changes made (all sites are found by pattern, so the tool works on 2.0.6.8
and 2.0.6.20; it stops if a pattern is missing or ambiguous):

 1. Web file table, flags only.
    - fupgrade.cgi, cablediagnostics_process.asp: add "session required"
      (0x2000).  Their handlers already validate the session cookie; only
      the flag was missing.
    - The engineering login, its pages and CGIs, and bootcode_update.cgi:
      add 0x100, which makes the server treat the name as not present.
 2. Web file table, handler wrappers.  restore_conf.cgi, config_data.bin,
    networktool.result, portcfg.json and vlanstatus.json get the flag 0x2000
    and a small wrapper that sends the cookie events (3 and 8) to the
    handler of ordinary pages and everything else to the original handler.
 3. The copy of the query string into the 1024-byte request buffer gets a
    length check (longer strings are dropped).
 4. The session cookie is sent with "SameSite=Strict".
 5. Both header checksums are recomputed.  Version and board name stay.

New code and strings go over the start of the bootloader update handler,
which nothing references once its table entry is disabled.
"""
import json
import struct
import sys
import zlib

sys.path.insert(0, __import__("os").path.dirname(__file__))
import webtable  # noqa: E402
from umimg import FLASH_BASE, Image  # noqa: E402

REVISION = "h1"

F_HIDDEN = 0x100      # server: the entry is not served (lookup result is dropped)
F_COOKIE = 0x2000     # server: parse cookies, ask the handler, else redirect to login

FLAG_ONLY = ("fupgrade.cgi", "cablediagnostics_process.asp")
WRAPPED = ("restore_conf.cgi", "config_data.bin", "networktool.result",
           "portcfg.json", "vlanstatus.json")
ENGINEERING = (
    "enginhidlogin.asp", "loginhidden_buffalo.cgi", "logouthidden_buffalo.cgi",
    "hiddenindex.asp", "hiddenpage.asp", "hiddenheader.asp", "hiddenfooter.asp",
    "hiddenblank.asp", "bootcode_update.asp", "bootcode_update.cgi",
    "rstbtntest.asp", "oemcfg.cgi", "hidden_led_check.cgi",
    "hidden_port_mode_check.cgi", "hidden_rstbtn.cgi", "hidden_rstbtnback.cgi",
)
CAVE_OWNER = "bootcode_update.cgi"
PAGE_ENTRY = "index.asp"
COOKIE_FMT = "Set-Cookie: %s=%s; path=/"
COOKIE_FMT_NEW = "Set-Cookie: %s=%s; path=/; SameSite=Strict"
QUERY_LIMIT_SHIFT = 10          # query strings of 1 << 10 bytes or more are dropped


def die(msg):
    raise SystemExit("mkpatched: " + msg)


def enc_branch(src, dst, link):
    """Thumb-2 BL (link) or B.W from address src to address dst."""
    off = dst - (src + 4)
    if off % 2 or not -(1 << 24) <= off < (1 << 24):
        die("branch out of range: %#x -> %#x" % (src, dst))
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    hw1 = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def dec_branch(four, addr):
    """Return ("bl" | "b", target) if the four bytes are a Thumb-2 BL or B.W."""
    hw1, hw2 = struct.unpack("<HH", four)
    if hw1 & 0xF800 != 0xF000 or hw2 & 0xD000 not in (0xD000, 0x9000):
        return None
    s = (hw1 >> 10) & 1
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    off = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
    if s:
        off -= 1 << 25
    return ("bl" if hw2 & 0xD000 == 0xD000 else "b"), addr + 4 + off


def checksums(raw):
    """(CRC-32 bytes for header+0x30, sum16 text for header+0x10) of the body."""
    size = int(raw[4:12], 16)
    body = bytes(raw[0x40:0x40 + size])
    crc = struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    s16 = b"%04X" % (sum(body[0::50]) & 0xFFFF)
    return crc, s16


class Patcher:
    def __init__(self, path):
        self.img = Image(path)
        self.raw = bytearray(self.img.raw)
        self.text_end = self.img.data_off          # image offset where .data starts
        self.changes = []                          # (address, old bytes, new bytes, why)
        self.check_input()
        self.rows = {}
        for addr, name, handler, data, flags in webtable.table(self.img):
            self.rows.setdefault(name, []).append((addr, handler, data, flags))

    # -- input checks -------------------------------------------------------
    def check_input(self):
        raw = self.raw
        if raw[:4] != b"UMHD":
            die("not a UMHD image")
        if int(raw[4:12], 16) != len(raw) - 0x40:
            die("size field does not match the file size")
        if raw[0x14:0x1C] != b"BSMP20XX":
            die("board name is not BSMP20XX")
        crc, s16 = checksums(raw)
        if raw[0x30:0x34] != crc or raw[0x10:0x14] != s16:
            die("input checksums do not match; refusing to patch an unknown image")
        if b"BSMP20-HARDENED" in raw:
            die("the input image is already patched")

    # -- low level ----------------------------------------------------------
    def put(self, addr, data, why):
        off = self.img.off(addr)
        if off is None or off + len(data) > len(self.raw):
            die("address %#x is outside the image" % addr)
        old = bytes(self.raw[off:off + len(data)])
        if old != bytes(data):
            self.raw[off:off + len(data)] = data
            self.changes.append((addr, old, bytes(data), why))

    def put32(self, addr, value, why):
        self.put(addr, struct.pack("<I", value), why)

    def entry(self, name):
        rows = self.rows.get(name, [])
        if len(rows) != 1:
            die("file table: %r found %d times, expected once" % (name, len(rows)))
        return rows[0]

    def in_text(self, addr):
        return FLASH_BASE + 0x40 <= addr < FLASH_BASE + self.text_end

    # -- locating things ----------------------------------------------------
    def branch_targets(self):
        """Map target -> list of sources for every BL/B.W-looking word pair in the text."""
        out = {}
        raw = self.img.raw
        for off in range(0x40, self.text_end - 3, 2):
            d = dec_branch(raw[off:off + 4], FLASH_BASE + off)
            if d and self.in_text(d[1]):
                out.setdefault(d[1], []).append(FLASH_BASE + off)
        return out

    def pointer_refs(self, lo, hi):
        """Addresses of aligned words in .data whose value points into [lo, hi)."""
        out = []
        raw = self.img.raw
        for off in range(self.text_end, len(raw) - 3, 4):
            v = struct.unpack_from("<I", raw, off)[0] & ~1
            if lo <= v < hi:
                out.append(self.img.addr_of(off))
        return out

    def find_query_copy(self):
        """The strcpy of the query string in the request-open function.

        ldr r3,[r7,#0x34]; adds r3,#0x17; mov r0,r3; ldr r1,[r7,#4]; bl strcpy;
        ldr r3,[r7,#0x34]; adds r3,#0x17; mov r0,r3; bl strlen;
        mov r3,r0; adds r2,r3,#1; ldr r3,[r7,#0x34]; str.w r2,[r3,#0x418]
        """
        head = bytes.fromhex("7b6b173318467968")
        mid = bytes.fromhex("7b6b17331846")
        tail = bytes.fromhex("03465a1c7b6bc3f81824")
        raw = self.img.raw
        hits = []
        pos = raw.find(head, 0x40, self.text_end)
        while pos >= 0:
            bl1 = pos + len(head)
            bl2 = bl1 + 4 + len(mid)
            if (raw[bl1 + 4:bl1 + 4 + len(mid)] == mid
                    and raw[bl2 + 4:bl2 + 4 + len(tail)] == tail):
                d1 = dec_branch(raw[bl1:bl1 + 4], FLASH_BASE + bl1)
                d2 = dec_branch(raw[bl2:bl2 + 4], FLASH_BASE + bl2)
                if d1 and d2 and d1[0] == d2[0] == "bl":
                    hits.append((FLASH_BASE + bl1, d1[1], d2[1]))
            pos = raw.find(head, pos + 2, self.text_end)
        if len(hits) != 1:
            die("query string copy: %d matches, expected one" % len(hits))
        return hits[0]

    def find_cookie_slot(self):
        strs = self.img.find_str(COOKIE_FMT)
        if len(strs) != 1:
            die("cookie format string: %d matches" % len(strs))
        slots = self.img.find_u32(strs[0])
        if len(slots) != 1 or not self.img.got_vma <= slots[0] < self.img.got_end:
            die("cookie format string: expected one GOT slot, got %r" % (slots,))
        return slots[0], strs[0]

    # -- the patch ----------------------------------------------------------
    def build(self):
        img = self.img
        page = self.entry(PAGE_ENTRY)[1]
        if not page & 1 or not self.in_text(page):
            die("page handler %#x does not look like a Thumb function" % page)
        page &= ~1

        cave_row = self.entry(CAVE_OWNER)
        cave = cave_row[1] & ~1
        if not self.in_text(cave):
            die("no handler to reuse for %s" % CAVE_OWNER)

        bl_site, strcpy_fn, strlen_fn = self.find_query_copy()
        got_slot, old_fmt = self.find_cookie_slot()

        # Lay the new code and strings out in the cave.
        blob = bytearray()

        def here():
            return cave + len(blob)

        def align4():
            while len(blob) % 4:
                blob.extend(b"\x00")

        # (a) bounded query copy: r0 = destination, r1 = source
        guard = here()
        blob += bytes.fromhex("70b5" "0446" "0d46" "0846")   # push {r4,r5,r6,lr}; mov r4,r0; mov r5,r1; mov r0,r1
        blob += enc_branch(here(), strlen_fn, True)          # bl strlen
        blob += struct.pack("<H", 0x0800 | (QUERY_LIMIT_SHIFT << 6))  # lsrs r0, r0, #10
        blob += bytes.fromhex("04d1" "2046" "2946")          # bne too_long; mov r0,r4; mov r1,r5
        blob += enc_branch(here(), strcpy_fn, True)          # bl strcpy
        blob += bytes.fromhex("70bd")                        # pop {r4,r5,r6,pc}
        blob += bytes.fromhex("0023" "2370" "70bd")          # too_long: movs r3,#0; strb r3,[r4]; pop {r4,r5,r6,pc}
        align4()

        # (b) one wrapper per handler that has no cookie check of its own
        wrappers = {}
        for name in WRAPPED:
            row = self.entry(name)
            orig = row[1]
            if not orig & 1 or not self.in_text(orig):
                die("%s: unexpected handler %#x" % (name, orig))
            w = here()
            blob += bytes.fromhex("0278" "032a" "03d0" "082a" "01d0")  # ldrb r2,[r0]; cmp r2,#3; beq page; cmp r2,#8; beq page
            blob += enc_branch(here(), orig & ~1, False)                # b.w original handler
            blob += enc_branch(here(), page, False)                     # page: b.w page handler
            align4()
            wrappers[name] = (w, orig & ~1)

        # (c) strings
        fmt = here()
        blob += COOKIE_FMT_NEW.encode() + b"\0"
        align4()
        marker = here()
        base_version = bytes(self.raw[0x34:0x3C]).decode("ascii")
        blob += ("BSMP20-HARDENED %s base %s" % (REVISION, base_version)).encode() + b"\0"
        align4()

        # The cave must be free: no branch from outside and no pointer in
        # .data may land in it, except the references we remove ourselves.
        cave_end = cave + len(blob)
        targets = self.branch_targets()
        ptrs = set(self.pointer_refs(FLASH_BASE + 0x40, FLASH_BASE + self.text_end))
        func_starts = sorted(set(targets) | {
            img.u32(p) & ~1 for p in ptrs})
        nxt = min(a for a in func_starts if a > cave)
        if nxt < cave_end:
            die("the reused handler is too short: next code target at %#x, need up to %#x"
                % (nxt, cave_end))
        for target, sources in targets.items():
            if cave <= target < cave_end and any(not cave <= s < nxt for s in sources):
                die("a branch from outside lands in the reused handler at %#x" % target)
        allowed = {cave_row[0] + 4}
        refs = [p for p in self.pointer_refs(cave, cave_end)]
        extra = [p for p in refs
                 if p not in allowed and not img.got_vma <= p < img.got_end]
        if extra:
            die("unexpected pointers into the reused handler: %s"
                % ", ".join("%#x" % p for p in extra))
        # GOT slots that hold the old handler address are only loaded by the
        # old handler itself (as its allocation key); make sure of that.
        for p in refs:
            if img.got_vma <= p < img.got_end:
                off = p - img.got_vma
                users = [a for a in img.find_u32(off) if self.in_text(a)]
                if any(not cave <= a < nxt for a in users):
                    die("GOT slot %#x of the reused handler is used elsewhere" % p)

        self.put(cave, bytes(blob), "new code and strings (over the bootloader update handler)")

        # Table edits.
        for name in FLAG_ONLY:
            a, h, d, f = self.entry(name)
            if f & (F_COOKIE | F_HIDDEN) or not h:
                die("%s: unexpected flags %#x" % (name, f))
            self.put32(a + 12, f | F_COOKIE, "%s: session required" % name)
        for name, (w, orig) in wrappers.items():
            a, h, d, f = self.entry(name)
            if f & (F_COOKIE | F_HIDDEN):
                die("%s: unexpected flags %#x" % (name, f))
            self.put32(a + 4, w | 1, "%s: handler -> wrapper" % name)
            self.put32(a + 12, f | F_COOKIE, "%s: session required" % name)
        for name in ENGINEERING:
            a, h, d, f = self.entry(name)
            if f & F_HIDDEN:
                die("%s: unexpected flags %#x" % (name, f))
            self.put32(a + 12, f | F_HIDDEN, "%s: not served" % name)
        self.put32(cave_row[0] + 4, 0, "%s: handler removed" % CAVE_OWNER)

        # Query copy and cookie format.
        self.put(bl_site, enc_branch(bl_site, guard, True), "query string copy -> length check")
        self.put32(got_slot, fmt, "cookie format string -> SameSite=Strict")

        # Header.
        crc, s16 = checksums(self.raw)
        self.raw[0x30:0x34] = crc
        self.raw[0x10:0x14] = s16

        return {
            "revision": REVISION,
            "base_version": base_version,
            "cave": cave, "cave_end": cave_end, "cave_limit": nxt,
            "guard": guard, "query_copy_site": bl_site,
            "strcpy": strcpy_fn, "strlen": strlen_fn,
            "page_handler": page,
            "wrappers": {n: {"wrapper": w, "original": o} for n, (w, o) in wrappers.items()},
            "cookie_format": fmt, "cookie_format_old": old_fmt, "cookie_got_slot": got_slot,
            "marker": marker,
            "flag_only": list(FLAG_ONLY), "wrapped": list(WRAPPED),
            "not_served": list(ENGINEERING),
            "crc32": crc.hex(), "sum16": s16.decode(),
            "changes": [{"address": a, "old": o.hex(), "new": n.hex(), "why": w}
                        for a, o, n, w in self.changes],
        }


def main():
    args = sys.argv[1:]
    manifest_path = None
    if "--manifest" in args:
        i = args.index("--manifest")
        manifest_path = args[i + 1]
        del args[i:i + 2]
    if len(args) != 2:
        die("usage: mkpatched.py VENDOR.flash OUT.flash [--manifest OUT.json]")
    p = Patcher(args[0])
    manifest = p.build()
    with open(args[1], "wb") as f:
        f.write(p.raw)
    if manifest_path:
        with open(manifest_path, "w") as f:
            json.dump(manifest, f, indent=1)
    changed = sum(len(c["new"]) // 2 for c in manifest["changes"])
    print("%s: base %s, %d changes, %d bytes changed besides the header checksums"
          % (args[1], manifest["base_version"], len(manifest["changes"]), changed))
    for c in manifest["changes"]:
        new = c["new"] if len(c["new"]) <= 16 else c["new"][:16] + "... (%d bytes)" % (len(c["new"]) // 2)
        old = c["old"] if len(c["old"]) <= 16 else c["old"][:16] + "..."
        print("  %08x  %-20s -> %-34s %s" % (c["address"], old, new, c["why"]))
    print("  header: crc32 %s, sum16 %s" % (manifest["crc32"], manifest["sum16"]))


if __name__ == "__main__":
    main()
