# Buffalo hardened

A security review of the firmware of the Buffalo **BS-MP20** series
multi-gigabit switches (**BS-MP2008**, **BS-MP2012**) and hardened builds of
that firmware.

The vendor firmware lets anyone who can reach the web interface replace the
firmware, download the settings with the administrator password, upload
other settings, and log in to hidden engineering pages with a password that
is the same on every unit. None of that needs a login. The product is from
2017 and the last vendor firmware (2.0.6.20, 2022) still has all of it.

The hardened images `h1` differ from the vendor images in 256 bytes. They
put the login in front of everything that lacked it, take the engineering
pages away and bound one buffer copy. Version number, size and behaviour
after login stay the vendor's.

| | |
|---|---|
| Devices | Buffalo BS-MP2008 (8 ports) and BS-MP2012 (12 ports), 10GBASE-T multi-gigabit |
| Chip | Broadcom BCM5340x ("Greyhound"), firmware runs on its ARM core without an operating system |
| Base firmware | 2.0.6.8 and 2.0.6.20 |
| Hardened images | `bsmp20-2068-h1.flash` and `bsmp20-20620-h1.flash` in [Releases](https://github.com/woffko/Buffalo-hardened/releases) |

| File | SHA-256 |
|---|---|
| `bsmp20-2068-h1.flash` | `600447851ac0ba1e1805e160897568448b970b237abed5f08c88d1079551b9bc` |
| `bsmp20-20620-h1.flash` | `0122471c840a46ecab453d756cb559f81770a7829dbe44dce08083e1ead2a0b5` |

> **Tested on one switch only.** Builds of this project ran on a single
> BS-MP2008, for both base versions. That unit ran a private variant with
> one extra change (fan alarm LED off, for non-stock cooling), not the exact
> files published here: the published files differ from it in 27 and 28
> bytes and have **not run on a device themselves**. Nothing has run on a
> BS-MP2012. Everything else is known from an emulator. There is no known
> way back if an image does not start. This is not a Buffalo product and
> Buffalo has nothing to do with it. You install it at your own risk.

## What the review found

Thirteen findings, B1 to B13, in [docs/findings.md](docs/findings.md). All
of the following work **without a login**, from any host that reaches the
management address, on 2.0.6.8 and on 2.0.6.20:

- `fupgrade.cgi` installs a firmware image; the image is protected by a
  checksum only (B1).
- `bootcode_update.cgi` writes a boot loader (B2).
- `config_data.bin` hands out the settings backup, which holds the
  administrator password (B3).
- `restore_conf.cgi` takes a settings file, password included (B4).
- An engineering login with a fixed password opens hidden pages (B6).
- A long query string overflows the request buffer (B7).

## What the hardened images do

- The firmware update, the settings backup and restore, the port and VLAN
  status files, the network tool result and the cable test need a login
  session.
- The engineering login, its pages and the boot loader update are no
  longer served.
- Query strings of 1024 bytes or more are dropped.
- The session cookie carries `SameSite=Strict`.

Details in [docs/hardened-image.md](docs/hardened-image.md).

**Not fixed:** plain HTTP only; a weak session cookie; no limit on login
attempts; three stack overflows and a double free that need a login
session. Keep the management address in a network you trust (the firmware
has a management VLAN setting) and leave session tracking on, as it is by
default.

## Which switches

| Switch | Vendor firmware | Hardened build |
|---|---|---|
| BS-MP2008 | has the findings (2.0.6.8, 2.0.6.20) | for it; a variant ran on one unit |
| BS-MP2012 | has the findings: it uses the same firmware file | for it by the code; never run |
| BS-XP2008, BS-XP2012 | probably the same: the BS-MP20 firmware carries the code for these boards too. Their firmware was not examined | **not for them** |

The firmware tells the boards apart by three bits of an I/O expander and
accepts an update only if the board name in the image header fits. Both
versions support the BS-MP2008 and the BS-MP2012 in the same way.

## How it was checked

**In an emulator.** The web server of the vendor image and of the hardened
image run under Unicorn, from both firmware partitions. Every check runs on
the vendor image first, to show the flaw, then on the hardened image:
948 checks for each version and 288 more for moving between
the versions, none failed. See [docs/testing.md](docs/testing.md).

**By a verifier.** `tools/verify_image.py` accounts for every byte that
differs from the vendor image.

**On one real switch.** One BS-MP2008, by its owner's report: the update
page takes the build after login, the switch starts and works, for the
2.0.6.8 build and for the 2.0.6.20 build. See the warning above for what
exactly ran, and [docs/testing.md](docs/testing.md#on-hardware).

## Installing

Take the image for the version you want from
[Releases](https://github.com/woffko/Buffalo-hardened/releases) and compare
its SHA-256 with the table above.

1. Save the settings (the backup page).
2. Log in and upload the file through the firmware update page. The
   vendor's readme says that the upload fails from a PC that has jumbo
   frames switched on.
3. After the restart, check that `http://ADDRESS/config_data.bin` no longer
   gives you the settings without a login; `sh tools/check_live.sh ADDRESS`
   does that and one more check, read-only.

The switch has two firmware partitions and the update writes to the one
that is not running, so the previous firmware stays in flash until the next
update. Whether and how the boot loader falls back to it is not known: the
boot loader is not in the firmware file and was not examined. Treat an
image that does not start as a unit that needs a flash programmer.

The way back is a vendor image, uploaded through the update page after
login. That works in the emulator and was not tried on a device. A
settings backup is restored only into the same or a newer version.

## Building it yourself

```
python3 -I tools/mkpatched.py bsmp20-2068.flash bsmp20-2068-h1.flash --manifest bsmp20-2068-h1.json
python3 -I tools/verify_image.py bsmp20-2068.flash bsmp20-2068-h1.flash bsmp20-2068-h1.json
sha256sum bsmp20-2068-h1.flash
```

The builder finds every place by pattern, works on both versions and gives
the same bytes every time. The vendor images are not part of this
repository; they are the vendor's public downloads (hashes in
[docs/hardened-image.md](docs/hardened-image.md#building-and-checking)).

## Files

```
tools/mkpatched.py             builds a hardened image and its manifest from a vendor image
tools/verify_image.py          checks an image against the vendor image and the manifest
tools/webtable.py              lists the web file table: what an image serves without a login
tools/check_live.sh            read-only: tells a hardened image from a vendor one on a running switch
tools/cfgdump.py               prints the settings of a configuration backup (never the password)
tools/umimg.py, mkelf.py, resolve_got.py, fnmap.py, disasm.py, showfn.py, callers.sh, layout.py, carve_gzip.py, ghidra/
                               review helpers
tests/emu.py                   the emulator
tests/test_patched.py          vendor image and hardened image side by side
tests/test_cross.py            moving between versions and images
tests/names-*.json             the addresses the tests need, for both versions
release/h1/                    manifests (every changed byte), checksums and test logs of the published images
docs/                          findings, the hardened images, tests and results on hardware
```

## Legal

The firmware is Buffalo's, and the readme that comes with it says "No
reprinting allowed". The images in Releases are that firmware with the 256
bytes changed as described here. Whoever prefers not to use them can build
identical files from the vendor's own download with `tools/mkpatched.py`.
Everything else in this repository is the work of this project. Nothing
here comes from Buffalo or is supported by them. There is no warranty of
any kind.
