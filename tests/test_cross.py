#!/usr/bin/env python3
"""Checks across firmware versions, under emulation.

test_patched.py runs one vendor image against its own hardened image.  This
script covers the move from one version to another: every image of the set
is run from both partitions and every other image is uploaded to it through
the firmware update page.  It also runs the firmware's own test of a
configuration backup header (model name and version) for each image.

    test_cross.py --set NAMES VENDOR HARDENED [--set ...] [--config BACKUP]

Not covered, as in test_patched.py: the boot loader and the start of the
written image on the hardware.
"""
import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import emu  # noqa: E402
import test_patched as tp  # noqa: E402

BOARDS = {3: "BS-MP2008", 4: "BS-MP2012"}
CTX = emu.SCRATCH[0] + 0xA000
TEXT = emu.SCRATCH[0] + 0xB000


class Img:
    def __init__(self, path, names, kind):
        self.path, self.names, self.kind = path, names, kind
        self.data = open(path, "rb").read()
        self.version = self.data[0x34:0x3C].decode("ascii")
        self.label = "%s %s" % (self.version, kind)


class Cell:
    """What upload_checks() needs to know about the running side."""

    def __init__(self, partition):
        self.partition = partition

    def other_partition(self):
        return emu.PARTITION[2 if self.partition == 1 else 1]


def uploads(res, images):
    for partition in (1, 2):
        cell = Cell(partition)
        for run in images:
            others = [u for u in images if u is not run]
            cases = [(u, True, "accepted") for u in others]
            if run.kind == "hardened":
                cases += [(u, False, "refused") for u in others if u.version != run.version][:1]
            for up, with_login, expect in cases:
                fw = emu.Firmware(run.path, run.names, partition=partition)
                fw.watch("fupgrade_handler")
                cookie = fw.login()[0] if with_login else None
                label = "[partition %d] %s running, upload of %s %s login" % (
                    partition, run.label, up.label, "after" if with_login else "without")
                r, fault = tp.safe(lambda: fw.post_file("/fupgrade.cgi", up.data, cookie=cookie,
                                                        field="firmware", filename="fw.flash"))
                if res.check(fault is None, "%s: no fault (%s)" % (label, fault)):
                    tp.upload_checks(res, cell, fw, r, up.data, label, expect)
        print("    partition %d: %d checks passed so far, %d failed"
              % (partition, res.passed, len(res.failed)))
        sys.stdout.flush()


def backup_accepted(fw, first_line):
    """Run the firmware's test of the first line of a configuration backup."""
    text = first_line.encode("ascii") + b"\nsysname=%41\n\0"
    fw.uc.mem_write(CTX, b"\0" * 0x80)
    fw.uc.mem_write(TEXT, text)
    fw.uc.mem_write(CTX + 0x38, struct.pack("<I", TEXT))
    return fw.call("cfg_version_check", 0, CTX) == 0


def backups(res, images, config):
    own = None
    if config:
        own = open(config, "rb").read().split(b"\n", 1)[0].decode("ascii")
        print("    first line of the backup: %s" % own)
    for run in images:
        for board, model in BOARDS.items():
            fw = emu.Firmware(run.path, run.names, board_type=board)
            fw.call("set_model_name")
            other = BOARDS[7 - board]
            who = "%s on a %s" % (run.label, model)
            for version in ("02000608", "02000620"):
                want = version <= run.version
                got = backup_accepted(fw, "firmware_version=%s/%s" % (model, version))
                res.check(got == want, "%s: a %s backup of version %s is %s" % (
                    who, model, version, "accepted" if want else "refused"))
            res.check(not backup_accepted(fw, "firmware_version=%s/02000608" % other),
                      "%s: a %s backup is refused" % (who, other))
            res.check(not backup_accepted(fw, "firmware_version=%s/02000621" % model),
                      "%s: a backup of a later version is refused" % who)
            if own:
                want = own.split("=")[1].split("/")[0] == model
                res.check(backup_accepted(fw, own) == want,
                          "%s: the owner's backup is %s" % (who, "accepted" if want else "refused"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", nargs=3, action="append", required=True,
                    metavar=("NAMES", "VENDOR", "HARDENED"))
    ap.add_argument("--config")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    images = []
    for names, vendor, hardened in args.set:
        images += [Img(vendor, names, "vendor"), Img(hardened, names, "hardened")]
    only = set(filter(None, args.only.split(",")))
    res = tp.Results()
    if not only or "backups" in only:
        print("configuration backup header test")
        backups(res, images, args.config)
        print("    %d checks passed, %d failed" % (res.passed, len(res.failed)))
    if not only or "uploads" in only:
        print("uploads between images: %s" % ", ".join(i.label for i in images))
        uploads(res, images)
    print("\nTOTAL: %d passed, %d failed" % (res.passed, len(res.failed)))
    for f in res.failed:
        print("  FAIL " + f)
    return 1 if res.failed else 0


if __name__ == "__main__":
    sys.exit(main())
