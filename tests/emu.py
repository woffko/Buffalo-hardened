#!/usr/bin/env python3
"""Run the web server of a BS-MP20 firmware image under Unicorn.

This is not a model of the switch.  The image is mapped at one of the two
firmware partitions, the vendor's own start-up code copies .data and applies
the load-offset relocation, and then the firmware's uIP application callback
(the web server) is called directly with TCP events made up by the harness.
Functions that need hardware or other tasks are replaced by Python hooks:
memory allocation (each block ends at an unmapped page, so a write past the
end of a block stops the run), time, console output, TCP send, flash erase
and write, the board type query and the configuration export and import.

Needs Unicorn (the project's .venv).
"""
import json
import os
import re
import struct
import sys

from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_MODE_ARM,
                     UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError)
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R9, UC_ARM_REG_SP)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import webtable  # noqa: E402
from umimg import Image  # noqa: E402

LINK_BASE = 0xF0100000
PARTITION = {1: 0xF0100000, 2: 0xF0280000}
FLASH = (0xF0000000, 0x1000000)
LOW_RAM = (0x00000000, 0x100000)
BOOT_RECORD = 0x02000000
STACK = (0x20000000, 0x40000)
SCRATCH = (0x28000000, 0x10000)
SENTINEL = 0x2F000000
HEAP_BASE = 0x30000000

UIP_ACKDATA, UIP_NEWDATA, UIP_POLL, UIP_CLOSE, UIP_ABORT, UIP_CONNECTED = 1, 2, 8, 0x10, 0x20, 0x40


class Fault(Exception):
    """The emulated code touched memory it should not have."""


class Response:
    def __init__(self, raw, closed, trace):
        self.raw = bytes(raw)
        self.closed = closed
        self.trace = trace          # (function name, event number) per watched call
        head, _, self.body = self.raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        self.status = lines[0].decode("latin1") if self.raw else ""
        self.headers = [ln.decode("latin1") for ln in lines[1:]]

    def header(self, name):
        name = name.lower() + ":"
        return [h.split(":", 1)[1].strip() for h in self.headers if h.lower().startswith(name)]

    def cookie(self):
        """The 'name=value' pair of the session cookie the server set, or None."""
        for v in self.header("Set-Cookie"):
            return v.split(";")[0]
        return None

    def kind(self):
        """served, dropped (no answer), login / englogin (sent to a login page)
        or redirect:<target>."""
        if not self.raw:
            return "dropped"
        m = re.search(rb'top\.location\.href = "([^"]*)"', self.body[:700])
        if m and b"redirectToLoginPage" in self.body[:700]:
            target = m.group(1).decode("latin1")
            return {"/usrlogin.asp": "login", "/enginhidlogin.asp": "englogin"}.get(
                target, "redirect:" + target)
        return "served"


class Firmware:
    def __init__(self, image_path, names_path, partition=1, session_mode=1,
                 board_type=3, verbose=False):
        self.image_path = image_path
        self.img = Image(image_path)
        self.partition = partition
        self.base = PARTITION[partition]
        self.delta = self.base - LINK_BASE
        names = json.load(open(names_path))
        self.fn = {k: int(v, 16) + self.delta for k, v in names["functions"].items()}
        self.var = {k: int(v, 16) for k, v in names["globals"].items()}
        self.verbose = verbose
        self.log = []               # console output of the firmware
        self.flash_ops = []         # ("erase"|"write", address, length)
        self.sent = bytearray()
        self.trace = []
        self.ticks = 5_000_000      # milliseconds since boot
        self.blocks = {}            # live heap blocks: address -> (size, map base, map size)
        self.heap_next = HEAP_BASE
        self.freed = {}
        self.double_frees = 0
        self.board_type = board_type
        self.config_export_text = b"exported-config-marker=%00\n"
        self.imported = []          # texts handed to the configuration import
        self.fault = None

        uc = self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(FLASH[0], FLASH[1], UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(FLASH[0], b"\xff" * FLASH[1])
        uc.mem_write(self.base, self.img.raw)
        uc.mem_map(LOW_RAM[0], LOW_RAM[1], UC_PROT_ALL)
        uc.mem_map(BOOT_RECORD, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(STACK[0], STACK[1], UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(SCRATCH[0], SCRATCH[1], UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(SENTINEL, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(SENTINEL, b"\xfe\xe7" * 8)      # b .
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

        # The loader leaves the number of the running partition and the
        # generation counter of its image at BOOT_RECORD + 0x14.
        uc.mem_write(BOOT_RECORD + 0x14, struct.pack("<I", (7 << 16) | partition))

        self._startup()
        self._hooks = {}
        self.hook("malloc", self._malloc)
        self.hook("free", self._free)
        self.hook("printf", self._printf)
        self.hook("get_ticks", lambda: self.ticks)
        self.hook("uip_send", self._uip_send)
        self.hook("uip_listen", lambda: 0)
        self.hook("timer_add", lambda: 0)
        self.hook("board_type", self._board_type)
        self.hook("board_rev", self._board_rev)
        self.hook("flash_erase", self._flash_erase)
        self.hook("flash_write", self._flash_write)
        self.hook("config_export", self._config_export)
        self.hook("config_import", self._config_import)
        self.call("httpd_init")
        self.call("set_session_mode", session_mode)
        self.conn = SCRATCH[0]
        self.appdata = SCRATCH[0] + 0x1000

    # -- machine ------------------------------------------------------------
    def _startup(self):
        """Run the vendor start-up code that copies .data and relocates it."""
        uc = self.uc
        # from "sub r0, pc, #8" up to the instruction that sets the stack pointer
        uc.emu_start(self.base + 0x2DC, self.base + 0x39C, count=20_000_000)
        if uc.reg_read(UC_ARM_REG_PC) != self.base + 0x39C:
            raise Fault("start-up code did not reach its end")
        self.got = self.img.got_vma

    def _unmapped(self, uc, access, address, size, value, user):
        self.fault = "unmapped access at %#x (size %d), pc=%#x lr=%#x" % (
            address, size, uc.reg_read(UC_ARM_REG_PC), uc.reg_read(UC_ARM_REG_LR))
        blk = self._block_before(address)
        if blk:
            self.fault += "; %d bytes past the end of a %d-byte heap block" % (
                address - (blk[0] + blk[1]), blk[1])
        return False

    def _block_before(self, address):
        best = None
        for a, (size, mbase, msize) in list(self.blocks.items()) + list(self.freed.items()):
            if mbase <= address < mbase + msize + 0x1000 and address >= a + size:
                best = (a, size)
        return best

    def hook(self, name, func):
        addr = self.fn[name]

        def cb(uc, address, size, user):
            ret = func()
            lr = uc.reg_read(UC_ARM_REG_LR)
            if ret is not None:
                uc.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, lr)
        self._hooks[name] = self.uc.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr)

    def watch(self, name, addr=None):
        """Record every call of a function with the event byte its first argument points to."""
        addr = self.fn[name] if addr is None else addr

        def cb(uc, address, size, user):
            r0 = uc.reg_read(UC_ARM_REG_R0)
            try:
                ev = uc.mem_read(r0, 1)[0]
            except UcError:
                ev = -1
            self.trace.append((name, ev))
        self.uc.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr)

    def arg(self, n):
        if n < 4:
            return self.uc.reg_read((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)[n])
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        return struct.unpack("<I", self.uc.mem_read(sp + 4 * (n - 4), 4))[0]

    def cstr(self, addr, limit=2000):
        out = bytearray()
        while len(out) < limit:
            b = self.uc.mem_read(addr + len(out), 1)[0]
            if not b:
                break
            out.append(b)
        return bytes(out)

    def u32(self, addr):
        return struct.unpack("<I", self.uc.mem_read(addr, 4))[0]

    def call(self, name, *args, limit=400_000_000):
        uc = self.uc
        addr = self.fn[name] if isinstance(name, str) else name
        for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            uc.reg_write(reg, val & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_SP, STACK[0] + STACK[1] - 0x100)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.reg_write(UC_ARM_REG_R9, self.got)
        self.fault = None
        try:
            uc.emu_start(addr | 1, SENTINEL, count=limit)
        except UcError as e:
            raise Fault(self.fault or "%s at pc=%#x" % (e, uc.reg_read(UC_ARM_REG_PC)))
        if uc.reg_read(UC_ARM_REG_PC) != SENTINEL:
            raise Fault("call of %s did not return (instruction limit)" % (name,))
        return uc.reg_read(UC_ARM_REG_R0)

    # -- replaced firmware functions ----------------------------------------
    def _malloc(self):
        size = self.arg(0)
        rounded = max(8, (size + 7) & ~7)
        msize = (rounded + 0xFFF) & ~0xFFF
        mbase = self.heap_next
        self.heap_next += msize + 0x1000            # leave one unmapped page after it
        self.uc.mem_map(mbase, msize, UC_PROT_READ | UC_PROT_WRITE)
        addr = mbase + msize - rounded
        self.uc.mem_write(mbase, b"\xa5" * msize)
        self.blocks[addr] = (size, mbase, msize)
        return addr

    def _free(self):
        # The vendor's connection close reads the list of per-connection
        # blocks before it lets the handler free its own block, so it walks
        # into a block that was just freed and frees it a second time (seen
        # on config_data.bin).  The device lives with that, so freed blocks
        # stay mapped here and a second free is only counted.
        addr = self.arg(0)
        if addr in self.blocks:
            self.freed[addr] = self.blocks.pop(addr)
        elif addr in self.freed:
            self.double_frees += 1
        elif addr:
            raise Fault("free of an unknown block %#x" % addr)
        return 0

    def _printf(self):
        fmt = self.cstr(self.arg(0)).decode("latin1")
        out, i, n = [], 0, 1
        while i < len(fmt):
            c = fmt[i]
            if c != "%":
                out.append(c)
                i += 1
                continue
            j = i + 1
            while j < len(fmt) and fmt[j] in "0123456789.-l":
                j += 1
            conv = fmt[j] if j < len(fmt) else ""
            spec = fmt[i:j].replace("l", "")
            if conv == "%":
                out.append("%")
            elif conv == "s":
                out.append(self.cstr(self.arg(n)).decode("latin1"))
                n += 1
            elif conv in "duxXc":
                v = self.arg(n)
                n += 1
                if conv == "d" and v & 0x80000000:
                    v -= 1 << 32
                out.append((spec + conv) % v if conv != "c" else chr(v & 0xFF))
            else:
                out.append(fmt[i:j + 1])
            i = j + 1
        text = "".join(out)
        self.log.append(text)
        if self.verbose:
            print("  [fw] " + text.strip())
        return 0

    def _uip_send(self):
        data, length = self.arg(0), self.arg(1)
        self.sent += self.uc.mem_read(data, length)
        return 0

    def _board_type(self):
        self.uc.mem_write(self.arg(0), bytes([self.board_type]))
        return 0

    def _board_rev(self):
        self.uc.mem_write(self.arg(1), struct.pack("<I", 1))
        return 0

    def _flash_erase(self):
        addr, length = self.arg(0), self.arg(1)
        self.flash_ops.append(("erase", addr, length))
        if not (FLASH[0] <= addr and addr + length <= FLASH[0] + FLASH[1]):
            raise Fault("flash erase outside the flash: %#x+%#x" % (addr, length))
        if length:
            self.uc.mem_write(addr, b"\xff" * length)
        return 0

    def _flash_write(self):
        addr, src, length = self.arg(0), self.arg(1), self.arg(2)
        self.flash_ops.append(("write", addr, length))
        if not (FLASH[0] <= addr and addr + length <= FLASH[0] + FLASH[1]):
            raise Fault("flash write outside the flash: %#x+%#x" % (addr, length))
        if length:
            self.uc.mem_write(addr, bytes(self.uc.mem_read(src, length)))
        return 0

    def _config_export(self):
        self.uc.mem_write(self.arg(0), self.config_export_text + b"\0")
        return 1

    def _config_import(self):
        self.imported.append(self.cstr(self.arg(0), 0x10000))
        return 1

    # -- web table ----------------------------------------------------------
    def table(self):
        return list(webtable.table(self.img))

    def handler_of(self, name):
        rows = [r for r in self.table() if r[1] == name]
        return (rows[0][2] & ~1) + self.delta if rows and rows[0][2] else None

    # -- TCP side -----------------------------------------------------------
    def set_credentials(self, user, password):
        self.uc.mem_write(self.var["user_name"], user.encode() + b"\0")
        self.uc.mem_write(self.var["user_password"], password.encode() + b"\0")

    def _appcall(self, flags, data=b""):
        uc = self.uc
        self.ticks += 10
        uc.mem_write(self.var["uip_conn"], struct.pack("<I", self.conn))
        uc.mem_write(self.var["uip_flags"], bytes([flags]))
        uc.mem_write(self.appdata, data + b"\0")
        uc.mem_write(self.var["uip_appdata"], struct.pack("<I", self.appdata))
        uc.mem_write(self.var["uip_len"], struct.pack("<H", len(data)))
        self.call("appcall")
        after = uc.mem_read(self.var["uip_flags"], 1)[0]
        return after in (UIP_CLOSE, UIP_ABORT)

    def http(self, request, ip=(10, 0, 90, 5), mss=1460, idle_rounds=4):
        """Deliver one request over a new connection and collect the answer."""
        uc = self.uc
        self.sent = bytearray()
        self.trace = []
        uc.mem_write(self.conn, b"\0" * 0x40)
        uc.mem_write(self.conn + 0x12, struct.pack("<H", mss))
        uc.mem_write(self.conn + 0x1C, b"\xff")
        uc.mem_write(self.var["uip_buf"] + 0x1C, bytes(ip))
        closed = self._appcall(UIP_CONNECTED)
        pos = 0
        while pos < len(request) and not closed:
            seg = request[pos:pos + mss]
            pos += len(seg)
            before = len(self.sent)
            closed = self._appcall(UIP_NEWDATA, seg)
            # the peer acknowledges whatever was sent in answer to this segment
            while not closed and len(self.sent) > before and pos >= len(request):
                before = len(self.sent)
                closed = self._appcall(UIP_ACKDATA)
        idle = 0
        while not closed and idle < idle_rounds:
            before = len(self.sent)
            closed = self._appcall(UIP_ACKDATA)
            idle = 0 if len(self.sent) > before else idle + 1
        if not closed:
            # leave no connection slot behind
            self._appcall(UIP_ABORT)
        return Response(self.sent, closed, list(self.trace))

    def get(self, path, cookie=None, **kw):
        req = "GET %s HTTP/1.1\r\nHost: 192.0.2.21\r\n" % path
        if cookie:
            req += "Cookie: %s\r\n" % cookie
        return self.http(req.encode("latin1") + b"\r\n", **kw)

    def post_form(self, path, fields, cookie=None, **kw):
        body = "&".join("%s=%s" % kv for kv in fields).encode("latin1")
        req = "POST %s HTTP/1.1\r\nHost: 192.0.2.21\r\n" % path
        if cookie:
            req += "Cookie: %s\r\n" % cookie
        req += ("Content-Type: application/x-www-form-urlencoded\r\n"
                "Content-Length: %d\r\n\r\n" % len(body))
        return self.http(req.encode("latin1") + body, **kw)

    def post_file(self, path, data, cookie=None, field="file", filename="upload.bin", **kw):
        boundary = "----WebKitFormBoundaryx7Ha2bQkJ0aTn3Zp"
        head = ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n" % (boundary, field, filename))
        tail = "\r\n--%s--\r\n" % boundary
        body = head.encode() + data + tail.encode()
        req = "POST %s HTTP/1.1\r\nHost: 192.0.2.21\r\n" % path
        if cookie:
            req += "Cookie: %s\r\n" % cookie
        req += ("Content-Type: multipart/form-data; boundary=%s\r\n"
                "Content-Length: %d\r\n\r\n" % (boundary, len(body)))
        return self.http(req.encode("latin1") + body, **kw)

    def login(self, user="admin", password="password", **kw):
        r = self.post_form("/login.cgi", [("username", user), ("password", password)], **kw)
        return r.cookie(), r
