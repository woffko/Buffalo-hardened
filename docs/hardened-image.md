# The hardened images h1

| File | Base | Size | SHA-256 |
|---|---|---|---|
| `bsmp20-2068-h1.flash` | 2.0.6.8 | 1 425 912 | `600447851ac0ba1e1805e160897568448b970b237abed5f08c88d1079551b9bc` |
| `bsmp20-20620-h1.flash` | 2.0.6.20 | 1 427 216 | `0122471c840a46ecab453d756cb559f81770a7829dbe44dce08083e1ead2a0b5` |

In each, 256 bytes differ from the vendor image: 32 listed changes and the
two header checksums. Size, version number and board name are the vendor's, so
the update page and the settings restore treat the image like the vendor
one. The findings B1 to B13 are in [findings.md](findings.md).

## What the images change

| # | Change | Against |
|---|---|---|
| 1 | `fupgrade.cgi` and `cablediagnostics_process.asp` need a login session. Their handlers already knew how to check the cookie; the table entry did not ask for it | B1, B5 |
| 2 | `restore_conf.cgi`, `config_data.bin`, `networktool.result`, `portcfg.json` and `vlanstatus.json` need a login session. Their handlers had no cookie check, so each gets a small wrapper that sends the cookie questions of the server to the handler of ordinary pages | B3, B4, B5 |
| 3 | The sixteen names of the engineering login, its pages and handlers, and `bootcode_update.cgi` are no longer served. The fixed password opens nothing | B2, B6 |
| 4 | The copy of the query string into the request buffer gets a length check: a query string of 1024 bytes or more is dropped, the page is served without it | B7 |
| 5 | The session cookie is sent with `SameSite=Strict` | B9 |
| 6 | Both header checksums are recomputed | — |

The new code (212 bytes with its strings) lies over the start of the boot
loader update handler, which nothing can reach once its table entry is
gone. It uses PC-relative branches only and its pointers follow the rule
of the start-up relocation, so it runs from either partition. A marker text
`BSMP20-HARDENED h1 base <version>` is stored with it; nothing shows it in
the web interface, and the version shown stays the vendor's.

## What changes for the person who uses the switch

- Nothing in daily use. The settings backup, the settings restore, the
  firmware update, the port and VLAN status and the cable test work as
  before, after login.
- The engineering pages are gone, and with them the update of the boot
  loader through the web interface.
- A request with a query string of 1024 bytes or more loses that string.

## What is not changed

- Plain HTTP. Whoever can read the traffic between the administrator and
  the switch reads the password. Keep the management address in a network
  you trust; the firmware has a "management VLAN" setting for that.
- The session cookie (B8). In the default mode a session is bound to the
  client address. Do not turn session tracking off.
- No limit on login attempts (B10).
- The stack overflows in `vlanconfig.cgi`, `StaticRouterPortAdd.cgi` and
  `ip_set.cgi` (B11) and the double free after a configuration download
  (B12). All of them need a login session.
- Against requests from other sites there is `SameSite=Strict` and nothing
  more.
- The TCP/IP stack and everything that is not the web server were not
  changed and were reviewed only where the web server touches them.
- The boot loader was not available and was not examined.

## Building and checking

Needs Python 3; for the tests and the disassembly Unicorn 2.1 and
Capstone 5:

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

The vendor images are not in this repository. They are the public
downloads of the BS-MP20 series firmware:

| File | Version | SHA-256 |
|---|---|---|
| `bsmp20-2068.flash` | 2.0.6.8 | `46bb7b2c659fe62a625e927231d8cbd52b555645a46b25def75495ece9c40303` |
| `bsmp20-20620.flash` | 2.0.6.20 | `cce2647dfe9e416af63e5016030bf0e431b00d2920c69792320933194122d443` |

```
python3 -I tools/mkpatched.py fw/bsmp20-2068.flash build/h1/bsmp20-2068-h1.flash --manifest build/h1/bsmp20-2068-h1.json
.venv/bin/python -I tools/verify_image.py fw/bsmp20-2068.flash build/h1/bsmp20-2068-h1.flash build/h1/bsmp20-2068-h1.json --code
```

- `mkpatched.py` finds every place by pattern and stops if a pattern is
  missing or ambiguous; that is how one tool serves both versions. The
  result is the same bytes every time.
- `verify_image.py` checks an image against the vendor image and the
  manifest: every differing byte is listed, every listed change is there,
  the checksums are right, new pointers can be relocated, branches in the
  new code go where the manifest says, and the code is changed nowhere
  else. With `--code` it prints the new code as disassembly.
- `tools/webtable.py IMAGE` lists the web file table with the flags of each
  name: a quick way to see what an image serves without a login.

## Other tools

`umimg.py` (image access by run-time address), `mkelf.py` (ELF wrapper for
Ghidra), `ghidra/` (headless scripts: base register for the position
independent code, block list, pseudocode dump), `resolve_got.py` (rewrites
the indirect loads in a pseudocode dump), `fnmap.py` (carries the addresses
the tests need from one version to another), `disasm.py`, `showfn.py`,
`callers.sh`, `layout.py`, `carve_gzip.py`, `cfgdump.py` (prints the
settings of a configuration backup; never prints the password),
`check_live.sh` (read-only: tells a hardened image from a vendor one on a
running switch by two requests without a session).
