#!/usr/bin/env python3
"""Run a vendor BS-MP20 image and its hardened build side by side under emulation.

Usage: python -I test_patched.py --vendor V.flash --patched P.flash --names NAMES.json
                                 [--config CONFIG.bin] [--only GROUP[,GROUP...]]

Every group is run on the vendor image too.  A check on the vendor image
shows that the test really sees the flaw (or the unchanged behaviour); the
matching check on the hardened image shows the fix.  The image is run from
both firmware partitions, because the device may boot it from either.

Groups: public, open, session, upgrade, restore, bootcode, engineering,
overflow, sweep.
"""
import argparse
import hashlib
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import emu  # noqa: E402

sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import mkpatched  # noqa: E402

# The vendor's fixed engineering password is a text in every vendor image.
# This file does not spell it out: main() finds it in the vendor image.
ENG_PASSWORD_SHA256 = "045a5454597bb257904673e59e1228122daf4a8457c987dde010229239152116"
ENG_PASSWORD = None
OPEN_READ = ("/config_data.bin", "/portcfg.json", "/vlanstatus.json",
             "/networktool.result", "/cablediagnostics_process.asp")
CHANGED = set(mkpatched.FLAG_ONLY) | set(mkpatched.WRAPPED) | set(mkpatched.ENGINEERING)


def find_eng_password(path):
    with open(path, "rb") as f:
        raw = f.read()
    for m in re.finditer(rb"[\x21-\x7e]{4,24}(?=\x00)", raw):
        if hashlib.sha256(m.group()).hexdigest() == ENG_PASSWORD_SHA256:
            return m.group().decode()
    sys.exit("the engineering password was not found in %s" % path)


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = []
        self.prefix = ""

    def check(self, cond, text):
        if cond:
            self.passed += 1
        else:
            self.failed.append(self.prefix + text)
            print("    FAIL: " + self.prefix + text)
        return cond


def cookie_prefix(secret):
    """First eight characters of a session cookie: a 16-bit function of the password."""
    c = 0
    for b in secret.encode("latin1"):
        c += ((~b) & 0xFF) + b * 0x100
    return "%08X" % (((c % 0xFFFF) + 0x1234) ^ 0xAA55)


class Bench:
    def __init__(self, args, partition, mode):
        self.args = args
        self.partition = partition
        self.mode = mode
        self.images = {"vendor": args.vendor, "patched": args.patched}

    def make(self, which, **kw):
        return emu.Firmware(self.images[which], self.args.names,
                            partition=self.partition, session_mode=self.mode, **kw)

    def other_partition(self):
        return emu.PARTITION[2 if self.partition == 1 else 1]


def safe(fn):
    """Run a request; turn an emulation fault into a result."""
    try:
        return fn(), None
    except emu.Fault as e:
        return None, str(e)


# ---------------------------------------------------------------------------
def g_public(res, b):
    for which in ("vendor", "patched"):
        fw = b.make(which)
        for path in ("/", "/usrlogin.asp", "/screen.css"):
            res.check(fw.get(path).kind() == "served", "%s: %s is served without login" % (which, path))
        res.check(fw.get("/index.asp").kind() == "login", "%s: /index.asp sends to the login page" % which)
        res.check(fw.get("/reset.cgi?reset_op=reboot").kind() == "login",
                  "%s: /reset.cgi sends to the login page" % which)
        res.check(fw.get("/no-such-page.asp").kind() == "dropped", "%s: unknown page gets no answer" % which)


def g_open(res, b):
    for which in ("vendor", "patched"):
        fw = b.make(which)
        name = fw.login()[0].split("=")[0]
        fw = b.make(which)                       # no session exists in this instance
        right = name + "=" + cookie_prefix("password") + "00000001"
        junk = [("no cookie", None, False),
                ("a cookie of zeros", name + "=" + "0" * 24, False),
                ("a cookie that is not hexadecimal", "cur_lang=en; " + name + "=" + "Z" * 24, False),
                ("the right password prefix but an old time", right + "%08X" % (fw.ticks - 400_000), False),
                # Without session tracking (not the default) the vendor design
                # accepts any cookie with the password prefix and a recent time.
                ("the right password prefix and a recent time", right + "%08X" % fw.ticks, b.mode == 0)]
        for path in OPEN_READ:
            for label, cookie, valid in junk:
                r = fw.get(path, cookie=cookie)
                what = "%s: %s with %s" % (which, path, label)
                if which == "patched" and not valid:
                    res.check(r.kind() == "login", what + " sends to the login page (got %s)" % r.kind())
                    res.check(b"exported-config-marker" not in r.raw, what + " does not leak the configuration")
                elif which == "patched":
                    res.check(r.kind() == "served", what + " is a session when sessions are not tracked (vendor design)")
                elif cookie is None:
                    res.check(r.kind() == "served", what + " is served (the flaw)")
        if which == "vendor":
            r = fw.get("/config_data.bin")
            res.check(b"exported-config-marker" in r.body, "vendor: the configuration is handed out without login (the flaw)")


def g_session(res, b):
    for which in ("vendor", "patched"):
        fw = b.make(which)
        bad, r = fw.login(password="wrong-password")
        res.check(bad is None and r.kind() == "served", "%s: a wrong password gives no cookie" % which)
        cookie, r = fw.login()
        if not res.check(cookie is not None, "%s: login gives a cookie" % which):
            continue
        res.check(cookie.split("=")[1][:8] == cookie_prefix("password"),
                  "%s: cookie prefix is the known function of the password" % which)
        attrs = r.header("Set-Cookie")[0]
        res.check(("SameSite=Strict" in attrs) == (which == "patched"),
                  "%s: Set-Cookie on login is %r" % (which, attrs))
        res.check(r.kind() == "redirect:/index.asp", "%s: login redirects to /index.asp" % which)
        for path in OPEN_READ + ("/index.asp", "/sysinfo.asp"):
            r = fw.get(path, cookie=cookie)
            res.check(r.kind() == "served", "%s: %s is served with the session (got %s)" % (which, path, r.kind()))
            new = r.cookie()
            if which == "patched" or path not in OPEN_READ:
                # the vendor image does not look at cookies on its open names
                res.check(new is not None, "%s: %s refreshes the cookie" % (which, path))
            if new:
                res.check(("SameSite=Strict" in r.header("Set-Cookie")[0]) == (which == "patched"),
                          "%s: refreshed cookie on %s carries SameSite only when patched" % (which, path))
                cookie = new
        r = fw.get("/config_data.bin", cookie=cookie)
        res.check(r.body == fw.config_export_text, "%s: the configuration download returns the exported text" % which)
        res.check(any("config.bin" in h for h in r.headers), "%s: the download has its file name header" % which)
        cookie = r.cookie() or cookie
        # the same cookie from another address
        r = fw.get("/index.asp", cookie=cookie, ip=(10, 0, 90, 77))
        want = "login" if b.mode == 1 else "served"
        res.check(r.kind() == want, "%s: cookie from another address -> %s (mode %d), got %s"
                  % (which, want, b.mode, r.kind()))
        r = fw.get("/config_data.bin", cookie=cookie, ip=(10, 0, 90, 77))
        if which == "patched" and b.mode == 1:
            res.check(r.kind() == "login", "patched: configuration with the cookie from another address is refused")
        # logout ends the session
        r = fw.get("/index.asp", cookie=cookie)
        cookie = r.cookie() or cookie
        fw.get("/logout.cgi", cookie=cookie)
        if b.mode == 1:
            r = fw.get("/config_data.bin", cookie=cookie)
            if which == "patched":
                res.check(r.kind() == "login", "patched: configuration after logout is refused (got %s)" % r.kind())
        # a session that has been idle for more than five minutes
        cookie, _ = fw.login()
        fw.ticks += 301_000
        r = fw.get("/index.asp", cookie=cookie)
        res.check(r.kind() == "login", "%s: an idle session expires" % which)
        if which == "patched":
            for path in OPEN_READ:
                res.check(fw.get(path, cookie=cookie).kind() == "login", "patched: %s with an expired session is refused" % path)
        # login with the parameters in the query string still works (query copy)
        fw.ticks += 301_000
        r = fw.get("/login.cgi?username=admin&password=password")
        res.check(r.cookie() is not None, "%s: login through a query string works" % which)


def upload_checks(res, b, fw, r, data, label, expect):
    target = b.other_partition()
    ops = fw.flash_ops
    if expect == "refused":
        res.check(not ops, "%s: nothing is erased or written (%d flash operations)" % (label, len(ops)))
        res.check(("fupgrade_handler", 5) not in r.trace, "%s: the upload handler gets no data" % label)
        res.check(r.kind() == "login", "%s: answer is the login page (got %s)" % (label, r.kind()))
        return
    res.check(bool(ops), "%s: the image is written" % label)
    res.check(all(target <= a and a + n <= target + 0x180000 for _, a, n in ops),
              "%s: only the other partition (%#x) is touched" % (label, target))
    res.check(any("partition %d" % (2 if b.partition == 1 else 1) in ln for ln in fw.log),
              "%s: firmware reports the other partition as the target" % label)
    stored = bytes(fw.uc.mem_read(target, len(data)))
    if expect == "accepted":
        res.check(stored[0x40:] == data[0x40:], "%s: the body in flash equals the uploaded body" % label)
        res.check(stored[:0x14] == data[:0x14] and stored[0x30:0x3C] == data[0x30:0x3C],
                  "%s: size, checksums and version in flash equal the upload" % label)
        res.check(stored[0x3C] == 0xAC and stored[0x3F] == 0x47
                  and struct.unpack(">H", stored[0x3D:0x3F])[0] == 8,
                  "%s: the generation counter is the running one plus one" % label)
        res.check(not any("invalid" in ln.lower() for ln in fw.log), "%s: no 'invalid' message (%r)" % (label, fw.log[-2:]))
        out = emu.SCRATCH[0] + 0x8000
        res.check(fw.call("image_crc_check", target, out) == 1,
                  "%s: the firmware's own checksum test accepts the stored image" % label)
        res.check(zlib.crc32(stored[0x40:]) & 0xFFFFFFFF == struct.unpack("<I", stored[0x30:0x34])[0],
                  "%s: CRC-32 of the stored body matches the header" % label)
    else:  # "crc-rejected"
        res.check(any("CRC invalid" in ln for ln in fw.log), "%s: the firmware rejects the image by checksum" % label)


def g_upgrade(res, b):
    vendor = open(b.images["vendor"], "rb").read()
    patched = open(b.images["patched"], "rb").read()
    broken = bytearray(patched)
    broken[0x9000] ^= 0x01
    cases = [
        # running image, uploaded file, with login, expectation
        ("vendor", patched, "the hardened image", False, "accepted"),   # the flaw: no login needed
        ("vendor", patched, "the hardened image", True, "accepted"),    # how the owner would install it
        ("vendor", bytes(broken), "a damaged image", True, "crc-rejected"),
        ("patched", vendor, "the vendor image", False, "refused"),
        ("patched", patched, "the hardened image", False, "refused"),
        ("patched", vendor, "the vendor image", True, "accepted"),      # the way back
        ("patched", patched, "the hardened image", True, "accepted"),
        ("patched", bytes(broken), "a damaged image", True, "crc-rejected"),
    ]
    for which, data, what, with_login, expect in cases:
        fw = b.make(which)
        fw.watch("fupgrade_handler")
        cookie = fw.login()[0] if with_login else None
        label = "%s running, upload of %s %s login" % (which, what, "after" if with_login else "without")
        r, fault = safe(lambda: fw.post_file("/fupgrade.cgi", data, cookie=cookie,
                                             field="firmware", filename="fw.flash"))
        if not res.check(fault is None, "%s: no fault (%s)" % (label, fault)):
            continue
        upload_checks(res, b, fw, r, data, label, expect)
    # a garbage cookie must not open the upload on the hardened image
    fw = b.make("patched")
    fw.watch("fupgrade_handler")
    r = fw.post_file("/fupgrade.cgi", vendor,
                     cookie="BSXP20XX=" + cookie_prefix("password") + "00000001%08X" % (fw.ticks - 400_000))
    upload_checks(res, b, fw, r, vendor, "patched running, upload with a made-up cookie", "refused")
    # the firmware's header test accepts the hardened image (board name, version rule)
    for which in ("vendor", "patched"):
        fw = b.make(which)
        buf = emu.SCRATCH[0] + 0x9000
        fw.uc.mem_write(buf, patched[:0x1000])
        res.check(fw.call("image_header_check", buf) == 1,
                  "%s running: the header test accepts the hardened image" % which)


def g_restore(res, b):
    cfg = open(b.args.config, "rb").read() if b.args.config else b"sysname=%41\nadminpriv=%01\n"
    for which in ("vendor", "patched"):
        fw = b.make(which)
        fw.watch("restore_handler")
        r, fault = safe(lambda: fw.post_file("/restore_conf.cgi", cfg, field="cfgfile", filename="config.bin"))
        res.check(fault is None, "%s: restore without login: no fault (%s)" % (which, fault))
        if which == "vendor":
            res.check(fw.imported == [cfg], "vendor: a configuration is taken in without login (the flaw)")
        else:
            res.check(not fw.imported, "patched: a configuration without login is not taken in")
            res.check(r is not None and r.kind() == "login", "patched: restore without login sends to the login page")
            res.check(r is not None and ("restore_handler", 5) not in r.trace, "patched: the restore handler gets no data")
        fw = b.make(which)
        cookie = fw.login()[0]
        r, fault = safe(lambda: fw.post_file("/restore_conf.cgi", cfg, cookie=cookie, field="cfgfile", filename="config.bin"))
        res.check(fault is None, "%s: restore after login: no fault (%s)" % (which, fault))
        res.check(fw.imported == [cfg], "%s: restore after login hands the exact file to the importer" % which)


def g_bootcode(res, b):
    blob = bytes(range(256)) * 40
    fw = b.make("vendor")
    r, fault = safe(lambda: fw.post_file("/bootcode_update.cgi", blob))
    res.check(fault is None and bool(fw.flash_ops),
              "vendor: a bootloader upload without login reaches the flash (%d operations; the flaw)" % len(fw.flash_ops))
    fw = b.make("patched")
    cookie = fw.login()[0]
    for label, ck in (("without login", None), ("with an administrator session", cookie)):
        r, fault = safe(lambda: fw.post_file("/bootcode_update.cgi", blob, cookie=ck))
        res.check(fault is None, "patched: bootloader upload %s: no fault (%s)" % (label, fault))
        res.check(r is not None and r.kind() == "dropped", "patched: bootloader upload %s gets no answer" % label)
        res.check(not fw.flash_ops, "patched: bootloader upload %s does not touch the flash" % label)


def g_engineering(res, b):
    # vendor: the fixed password opens the engineering pages
    fw = b.make("vendor")
    res.check(fw.get("/enginhidlogin.asp").kind() == "served", "vendor: the engineering login page is served")
    r = fw.post_form("/loginhidden_buffalo.cgi", [("password", ENG_PASSWORD)])
    eng = r.cookie()
    res.check(eng is not None, "vendor: the fixed password gives an engineering session (the flaw)")
    if eng:
        res.check(fw.get("/hiddenindex.asp", cookie=eng).kind() == "served", "vendor: engineering pages open with it")
    eng_name = eng.split("=")[0] if eng else "BSXP20XX_HIDDEN"
    forged = "%s=%s%08X%08X" % (eng_name, cookie_prefix(ENG_PASSWORD), 0x1234, 0)
    if b.mode == 0:
        fw = b.make("vendor")
        forged_now = forged[:-8] + "%08X" % fw.ticks
        res.check(fw.get("/hiddenindex.asp", cookie=forged_now).kind() == "served",
                  "vendor, sessions not tracked: a computed cookie opens the engineering pages with no login at all")
    # patched: every engineering name is gone
    fw = b.make("patched")
    admin = fw.login()[0]
    for name in mkpatched.ENGINEERING:
        for label, ck in (("no cookie", None), ("an administrator session", admin),
                          ("a computed engineering cookie", forged[:-8] + "%08X" % fw.ticks)):
            r, fault = safe(lambda: fw.get("/" + name, cookie=ck))
            res.check(fault is None and r.kind() == "dropped",
                      "patched: GET /%s with %s gets no answer (%s)" % (name, label, fault or r.kind()))
        r, fault = safe(lambda: fw.post_form("/" + name, [("password", ENG_PASSWORD)]))
        res.check(fault is None and r.kind() == "dropped" and r.cookie() is None,
                  "patched: POST /%s with the fixed password gets no answer" % name)
    res.check(fw.get("/index.asp", cookie=admin).kind() == "served", "patched: the administrator session still works afterwards")


def g_overflow(res, b):
    for which in ("vendor", "patched"):
        fw = b.make(which)
        base = fw.get("/usrlogin.asp").body
        for n, mss in ((1022, 1460), (1023, 1460)):
            r, fault = safe(lambda: fw.get("/usrlogin.asp?" + "A" * n, mss=mss))
            res.check(fault is None and r.body == base, "%s: a %d-byte query string is harmless" % (which, n))
        for n, mss in ((1024, 1460), (1096, 1460), (1097, 1460), (1400, 1460), (1540, 1600)):   # the request must fit one segment
            fw = b.make(which)
            r, fault = safe(lambda: fw.get("/usrlogin.asp?" + "A" * n, mss=mss))
            if which == "patched":
                res.check(fault is None and r.body == base,
                          "patched: a %d-byte query string is dropped and the page is served (%s)" % (n, fault))
                res.check(fw.get("/usrlogin.asp").body == base, "patched: the server still answers after it")
            elif n >= 1097:
                res.check(fault is not None and "heap block" in fault,
                          "vendor: a %d-byte query string writes past the request block (the flaw): %s" % (n, fault))
        # a long form body was already bounded by the vendor; it must stay harmless
        fw = b.make(which)
        r, fault = safe(lambda: fw.post_form("/login.cgi", [("username", "A" * 700), ("password", "B" * 700)]))
        res.check(fault is None and r.cookie() is None, "%s: a 1400-byte login form is harmless" % which)
        # a long cookie header
        r, fault = safe(lambda: fw.get("/index.asp", cookie="BSXP20XX=" + "C" * 1300))
        res.check(fault is None and r.kind() == "login", "%s: a 1300-byte cookie is harmless" % which)


def g_sweep(res, b):
    """Every name in the file table, without and with a session, on both images."""
    out = {}
    for which in ("vendor", "patched"):
        fw = b.make(which)
        names = [row[1] for row in fw.table()]
        seen = set()
        rows = {}
        faults = 0
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            path = "/" + name
            r, fault = safe(lambda: fw.get(path))
            if fault:
                faults += 1
                fw = b.make(which)
            anon = ("fault", fault) if fault else (r.kind(), r.body)
            fw.ticks += 301_000
            r, fault = safe(lambda: fw.get(path, cookie=fw.login()[0]))
            if fault:
                faults += 1
                fw = b.make(which)
            auth = ("fault", fault) if fault else (r.kind(), r.body)
            rows[name] = (anon, auth)
        out[which] = rows
        bad = sorted(n for n, (x, y) in rows.items() if "fault" in (x[0], y[0]))
        print("    %s: %d names, %d requests stopped on missing hardware in emulation (%s)"
              % (which, len(rows), faults, ", ".join(bad)))
    v, p = out["vendor"], out["patched"]
    res.check(set(v) == set(p), "both images have the same names")
    same = diff = 0
    for name in v:
        if name in CHANGED:
            continue
        if v[name] == p[name]:
            same += 1
        else:
            diff += 1
            res.check(False, "/%s behaves differently: vendor %s/%s, patched %s/%s"
                      % (name, v[name][0][0], v[name][1][0], p[name][0][0], p[name][1][0]))
    res.check(diff == 0, "%d untouched names answer byte for byte the same on both images" % same)
    for name in sorted(CHANGED):
        (va, vs), (pa, ps) = v[name], p[name]
        if name in mkpatched.ENGINEERING:
            res.check(pa[0] == "dropped" and ps[0] == "dropped",
                      "/%s: patched gives no answer (vendor: %s / %s)" % (name, va[0], vs[0]))
        else:
            res.check(pa[0] == "login", "/%s: patched sends to the login page without a session (vendor: %s)" % (name, va[0]))
            res.check(ps == vs, "/%s: with a session the answer equals the vendor's (%s)" % (name, ps[0]))
    public = sorted(n for n in p if p[n][0][0] == "served")
    dynamic = [n for n in public if not n.endswith((".js", ".css", ".png", ".gif", ".ico", ".jpg"))]
    res.check(set(dynamic) <= {"", "usrlogin.asp", "login.cgi", "redirect.htm"},
              "patched: the only non-static names served without a session are %r" % dynamic)
    print("    patched, served without a session: %d names (%d scripts, styles and pictures; others: %r)"
          % (len(public), len(public) - len(dynamic), dynamic))


GROUPS = [("public", g_public), ("open", g_open), ("session", g_session),
          ("upgrade", g_upgrade), ("restore", g_restore), ("bootcode", g_bootcode),
          ("engineering", g_engineering), ("overflow", g_overflow), ("sweep", g_sweep)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor", required=True)
    ap.add_argument("--patched", required=True)
    ap.add_argument("--names", required=True)
    ap.add_argument("--config")
    ap.add_argument("--only", default="")
    ap.add_argument("--matrix", default="1:1,2:1,1:0",
                    help="partition:session-mode pairs (mode 1 = sessions tracked per address, the default setting)")
    args = ap.parse_args()
    global ENG_PASSWORD
    ENG_PASSWORD = find_eng_password(args.vendor)
    only = set(filter(None, args.only.split(",")))
    res = Results()
    for pair in args.matrix.split(","):
        partition, mode = (int(x) for x in pair.split(":"))
        b = Bench(args, partition, mode)
        for name, fn in GROUPS:
            if only and name not in only:
                continue
            if name == "sweep" and mode != 1:
                continue
            res.prefix = "[partition %d, mode %d] %s: " % (partition, mode, name)
            before = res.passed, len(res.failed)
            print("partition %d, session mode %d: %s" % (partition, mode, name))
            sys.stdout.flush()
            fn(res, b)
            print("    %d checks passed, %d failed" % (res.passed - before[0], len(res.failed) - before[1]))
    print("\nTOTAL: %d passed, %d failed" % (res.passed, len(res.failed)))
    for f in res.failed:
        print("  FAIL " + f)
    return 1 if res.failed else 0


if __name__ == "__main__":
    sys.exit(main())
