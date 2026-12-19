#!/usr/bin/env python3
"""List the web server file table of a Broadcom UM firmware image.

Each entry is {name, handler, data, flags, type}. A resource is protected by
the session cookie only when its flags contain 0x2000 (the server then feeds
cookies to the handler and redirects to the login page when none is valid).

Usage: python3 -I webtable.py IMAGE [--all]
Without --all only resources that the server serves without a valid session
are listed, static files left out.
"""
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from umimg import Image  # noqa: E402

F_COOKIE = 0x2000
F_QUERY = 0x4000
F_UPLOAD = 0x8000
F_SETCOOKIE = 0x40000
F_OPEN = 0x100000
STATIC_EXT = (".js", ".css", ".png", ".gif", ".ico", ".htm")


def table_start(img):
    """Address of the first entry of the file table of the "WEB" server.

    The server definition is a 0x1c-byte record in .data: name, port at
    +0x10, pointer to the resource groups at +0x14.  A group is four words:
    URL prefix, entries, handler, flags.  The first entry has an empty name
    (the document served for "/"), so it cannot be found by its name.
    """
    pos = img.raw.find(b"WEB\0", img.data_off)
    while pos >= 0:
        a = img.addr_of(pos)
        if pos % 4 == 0 and img.u32(a + 0x10) == 80:
            group = img.u32(a + 0x14)
            if group and img.cstr(img.u32(group) or 0) == "/":
                return img.u32(group + 4)
        pos = img.raw.find(b"WEB\0", pos + 1)
    raise SystemExit("cannot locate the WEB server definition")


def table(img):
    """Yield (entry address, name, handler, data, flags)."""
    a = table_start(img)
    first = True
    while True:
        name_ptr = img.u32(a)
        if not name_ptr:
            return
        name = img.cstr(name_ptr)
        if name is None:
            if not first or img.raw[img.off(name_ptr)] != 0:
                return
            name = ""
        first = False
        yield a, name, img.u32(a + 4), img.u32(a + 8), img.u32(a + 12)
        a += 20


def main():
    img = Image(sys.argv[1])
    show_all = "--all" in sys.argv
    rows = list(table(img))
    print("%d entries, table at %#x" % (len(rows), rows[0][0]))
    for addr, name, handler, data, flags in rows:
        protected = bool(flags & F_COOKIE)
        static = handler == 0 and name.endswith(STATIC_EXT)
        if not show_all and (protected or static):
            continue
        kind = []
        if flags & F_UPLOAD:
            kind.append("upload")
        if flags & F_QUERY:
            kind.append("params")
        if flags & F_OPEN:
            kind.append("dynamic")
        if flags & F_SETCOOKIE:
            kind.append("sets-cookie")
        print("%-30s flags=%08x handler=%08x %-9s %s" % (
            name, flags, handler & ~1, "protected" if protected else "OPEN", ",".join(kind)))


if __name__ == "__main__":
    main()
