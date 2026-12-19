#!/usr/bin/env python3
"""Carve gzip members (the compressed web resources) out of a firmware image.

Usage: python3 -I carve_gzip.py IMAGE OUTPUT_DIR
Writes each member as OFFSET.bin (or .js/.css/.html/.png by content sniffing)
and prints an index.
"""
import os
import sys
import zlib


def sniff(buf):
    head = buf[:256].lstrip()
    if buf.startswith(b"\x89PNG"):
        return "png"
    if buf.startswith(b"GIF8"):
        return "gif"
    low = head.lower()
    if low.startswith(b"<!doctype") or low.startswith(b"<html"):
        return "html"
    if b"{" in buf[:400] and (b"font" in buf[:2000] or b"color" in buf[:2000]) and b"function" not in buf[:2000]:
        return "css"
    return "js"


def main():
    src, outdir = sys.argv[1], sys.argv[2]
    data = open(src, "rb").read()
    os.makedirs(outdir, exist_ok=True)
    pos = 0
    count = 0
    while True:
        pos = data.find(b"\x1f\x8b\x08", pos)
        if pos < 0:
            break
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = d.decompress(data[pos:pos + (4 << 20)])
        except zlib.error:
            pos += 1
            continue
        if not d.eof or not out:
            pos += 1
            continue
        used = len(data[pos:pos + (4 << 20)]) - len(d.unused_data)
        name = "%06x.%s" % (pos, sniff(out))
        with open(os.path.join(outdir, name), "wb") as fh:
            fh.write(out)
        print("%s  packed=%d  size=%d" % (name, used, len(out)))
        count += 1
        pos += used
    print("members:", count)


if __name__ == "__main__":
    main()
