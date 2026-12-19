# Tests

## In the emulator

`tests/emu.py` maps an image at either firmware partition, runs the
vendor's own start-up code (copy of the data, relocation by the load
offset) under Unicorn and drives the web server through its uIP callback.
Hardware, flash, time and the heap are Python hooks; a write past a heap
block stops the run.

```
.venv/bin/python -I tests/test_patched.py --vendor fw/bsmp20-2068.flash \
    --patched build/h1/bsmp20-2068-h1.flash --names tests/names-02000608.json
.venv/bin/python -I tests/test_cross.py \
    --set tests/names-02000608.json fw/bsmp20-2068.flash build/h1/bsmp20-2068-h1.flash \
    --set tests/names-02000620.json fw/bsmp20-20620.flash build/h1/bsmp20-20620-h1.flash
```

`test_patched.py` runs every check on the vendor image first, to show the
flaw or the unchanged behaviour, and then on the hardened image; all of it
from both partitions, and once more with session tracking off.

| Group | What it shows |
|---|---|
| `public` | The login page and the static files are served without a session on both images |
| `open` | The names that the vendor image serves without a login (B3, B5) send to the login page on the hardened image and work after login |
| `session` | Login, the cookie, wrong and outdated cookies; after login the hardened image answers as the vendor image does |
| `upgrade` | The vendor image takes an upload without a login (B1). The hardened image refuses it without a login and with a made-up cookie, takes the vendor image and itself after login (the way back and the next update), and refuses a damaged file by checksum |
| `restore` | A settings file without a login is taken in by the vendor image (B4) and not by the hardened one; after login the exact file reaches the importer |
| `bootcode` | A boot loader upload without a login reaches the flash on the vendor image (B2); on the hardened image it gets no answer and touches nothing, with or without a session |
| `engineering` | The fixed password gives a session on the vendor image (B6); on the hardened image none of the sixteen names answers, whatever the cookie |
| `overflow` | Query strings of 1097 bytes and more write past the heap block on the vendor image (B7); the hardened image drops them and goes on serving |
| `sweep` | Every name of the web file table, without a session: the hardened image serves the login page, `login.cgi` and static files and nothing else |

`test_cross.py` moves between the versions: every image from both
partitions, an upload of every other image through the update page, and
the firmware's own test of a configuration backup header.

`tests/names-*.json` hold the addresses the harness needs. For another
build they are derived with `tools/fnmap.py`, which needs a pseudocode dump
of 2.0.6.8 for the function boundaries (made with the scripts in
`tools/ghidra/`; it is vendor code and not published).

### Results

Run of 2026-12-19 on the published images, with the files of this
repository (`release/h1/*.log`):

| Run | Result |
|---|---|
| `test_patched.py`, 2.0.6.8 | 948 passed, 0 failed |
| `test_patched.py`, 2.0.6.20 | 948 passed, 0 failed |
| `test_cross.py`, both versions | 288 passed, 0 failed |

Seven of the 392 names stop on missing hardware in the emulator, on both
images alike (`autodos.asp`, `autodos.cgi`, `ip_set.cgi`, `qos.cgi`,
`qosmapping.cgi`, `setport.cgi`, `staticmacfilterdel.cgi`); they are
compared up to that point.

### Limits

- The emulator runs the web server and what it calls. The switch chip, the
  PHYs, the Ethernet driver below uIP, timers and interrupts are hooks or
  do not run.
- The boot loader is not part of the vendor image. Start-up on a device
  and the loader's choice between the two partitions are not covered.
- A settings restore is followed up to the importer; what the importer
  does with a hostile file was not tested.

## On hardware

**One unit: a BS-MP2008.** No BS-MP2012 and no second BS-MP2008 has run any
build of this project.

On 2026-12-19 the owner of that unit installed, through the firmware
update page after login, first the build of 2.0.6.8 (over vendor 2.0.6.8)
and then the build of 2.0.6.20, and reports for both that the switch starts
and works. Nothing else is known from the device: the checks of the tables
above were not repeated on it, and `tools/check_live.sh` was not run
against it.

The unit has non-stock cooling, so the files it ran were a private variant
of these images with one more change: the fan status poll returns at its
first instruction, which keeps the fan alarm LED off. Against the
published files that variant differs in 27 bytes (2.0.6.8) and 28 bytes
(2.0.6.20): two bytes of code, the marker text that names the variant, and
the header checksums. The variant is not part of this repository. **The
published files themselves, with the fan alarm working, have not run on a
device.**

What that one unit shows: the update page takes a build of this tool after
login and the boot loader starts it, for both base versions. The way back
to a vendor image was not tried on the device.
