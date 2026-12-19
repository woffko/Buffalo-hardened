# Findings in the vendor firmware

Buffalo BS-MP20 series firmware, versions 2.0.6.8 (2018) and 2.0.6.20
(2022, the latest when this was written in December 2026). Static review with Ghidra and the scripts in `tools/`,
then confirmation in the emulator of `tests/`. Both versions have every
finding of this list. Nothing here was tried against a real switch.

## The firmware

- One file for the BS-MP2008 and the BS-MP2012: a Broadcom "UM" image, a
  0x40-byte `UMHD` header followed by raw ARM/Thumb code for the processor
  core inside the switch chip (Broadcom BCM5340x "Greyhound"). No operating
  system; the web server is uIP with the vendor's handlers on top.
- The header holds a CRC-32 of the body and a 16-bit sum of every 50th
  byte. There is no signature.
- Two firmware partitions (`0xF0100000` and `0xF0280000`). The update page
  writes an upload to the partition that is not running. The code is
  position independent and relocates its pointers at start, so one image
  runs from either partition.
- The boot loader is not part of the firmware file.
- The same source tree serves four boards, told apart by three bits of an
  I/O expander: BS-XP2008, BS-XP2012, BS-MP2008 and BS-MP2012. The update
  page accepts an image only if the board name in its header (`BSMP20XX`
  here) fits the running board.

## Findings

"Shown" means reproduced in the emulator by `tests/test_patched.py`, which
runs each check on the vendor image first; "read" means found by reading
the code.

| # | Finding | Who can use it | Basis |
|---|---|---|---|
| B1 | `fupgrade.cgi` takes a firmware image without a login. The image is protected by a CRC only, so anyone who can reach the web server can replace the firmware | any host that reaches the management address | shown |
| B2 | `bootcode_update.cgi` takes a boot loader upload without a login and writes to flash | same | shown |
| B3 | `config_data.bin`, the settings backup, is handed out without a login. It holds the administrator password | same | shown |
| B4 | `restore_conf.cgi` takes a settings file without a login: whoever sends one sets the configuration and the password | same | shown |
| B5 | `portcfg.json`, `vlanstatus.json`, `networktool.result` and `cablediagnostics_process.asp` answer without a login | same | shown |
| B6 | An engineering login with a fixed password, the same on every unit and readable in the image, opens hidden pages (factory tests, serial number and MAC address, boot loader update). With session tracking off, a cookie computed from that password opens them with no login request at all | same | shown |
| B7 | The query string of a request is copied into a 1024-byte buffer without a length check, before any login. 1097 bytes and more write past the heap block | same | shown |
| B8 | The session cookie is a 16-bit function of the password followed by a session number and a time. In the default mode a session is bound to the client address; with session tracking off, any cookie with the right 16 bits and a recent time is accepted | with session tracking off: whoever tries the 65 535 values | shown |
| B9 | No protection against requests from other sites: no `SameSite`, no token, nothing looks at `Origin` or `Referer` | a web page in the administrator's browser | read |
| B10 | No limit on login attempts | any host | read |
| B11 | Stack overflows in `vlanconfig.cgi`, `StaticRouterPortAdd.cgi` and `ip_set.cgi` | a logged-in administrator; through B9 a web page | read |
| B12 | A double free when a connection closes after a configuration download | a logged-in administrator | read |
| B13 | Plain HTTP only | whoever can read the traffic | read |

The hardened image closes B1 to B7 and adds `SameSite=Strict` against B9.
B8 and B10 to B13 are open; see [hardened-image.md](hardened-image.md).

The engineering password is not spelled out in this repository. The test
that needs it finds it in the vendor image.

## Which switches

- **BS-MP2008 and BS-MP2012** with firmware 2.0.6.8 or 2.0.6.20: all of the
  above, by the code. Both versions were reviewed and both were run in the
  emulator.
- **BS-XP2008 and BS-XP2012:** the BS-MP20 firmware carries the code for
  these boards as well, which suggests that their own firmware is built
  from the same source and shares the findings. Their firmware files were
  not examined, and the images of this project are not for them.
- Other firmware versions of the BS-MP20 series were not examined.
