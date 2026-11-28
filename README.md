# Opus-CBCS 1.79 Y2K fix

A binary patch for **Opus-CBCS 1.79** (DOS BBS, 1997), which has several year-2000 bugs.
There was never an official Y2K update for Opus. 1.79 is the last release.

`bin/OPUS.EXE` is the patched program. It replaces `OPUS.EXE` from `oexe179.zip`.
Everything else in an Opus 1.79 install stays as it is.

| File | Size | MD5 |
|---|---|---|
| original `OPUS.EXE` (oexe179.zip, 1997-04-30) | 263264 | `c895dbdb7bf15559c44cbee6936bcf22` |
| patched `bin/OPUS.EXE` | 263264 | `3c164f87200f8496813c08842e1491d6` |

## What was wrong and what was fixed

The two message-date bugs (1 and 2) are the serious ones: they damage every message
Opus writes or reads after 1999. The rest are wrong dates on screen.

| # | Where (file offset) | Bug in 1.79 | After the patch |
|---|---|---|---|
| 1 | `0x7399` message date normaliser | Opus rebuilds the message header date (FTS-0001 `DD Mon YY  HH:MM:SS`) from its internal stamp as *year + 80*. From 2000 on it writes a 3-digit year that gets cut off: `27 Nov 26` becomes `27 Nov 106 10:11:1`. | `27 Nov 26 10:11:12` |
| 2 | `0x7184` date text to stamp | A 2-digit year was taken as 1980 + yy, so `01 Jan 00` was stored as 1980 and `27 Nov 26` as 2006. That breaks message ordering, "new since" checks and age-based purges. | 00–79 means 2000–2079, 80–99 means 1980–1999. A year written as `100`…`127` by other buggy software is read as 2000–2027. |
| 3 | `0x712c` `%Y` in date formats (user-visible dates such as last call) | 2000 shows as `10`, 2026 as `12` | `00`, `26` |
| 4 | `0x11d82` file list date `mm-dd-yy` | `03-07-100` | `03-07-00` |
| 5 | `0x12377` "Uploaded by … On: mm-dd-yy" | year `100`, `126`, … | `00`, `26` |
| 6 | `0x12f43` "Files Uploaded/Added since m/dd/yy" | year `100`, `126`, … | `00`, `26` |
| 7 | `0x2d943` subscription expiry date | `Mar 07, 19100` | `Mar 07, 2000` |
| 8 | `0x36d9c` file date style 7 (config setting) | `27 Nov 1926` (a hard-coded "19" in front of the 2-digit year) | `27 Nov 2026` |

Already Y2K-safe in 1.79, so not changed:
- the FTS-0001 date for new messages and the "Begin" log line (both print year mod 100);
- file date styles 1–3 and 6;
- the C runtime's DOS date and time code.

## How it was done

- OPUS.EXE is Microsoft C code linked with PLINK86 overlays: 188 overlays, all loaded into
  the same 64 KB code segment as the main program.
- Each fix replaces instructions in place, using the same number of bytes. The file size
  doesn't change.
- New code lives in unused zero padding:
  - a 10-byte "year mod 100" routine at `0x7c25` in the always-loaded part of the program;
  - small stubs at `0x130fa` and `0x2d9f2` inside two overlays.
- Two format strings in the data segment were changed: the expiry date and file date style 7.

`tools/mkpatch.py` makes the patched file from the original. It checks the original
bytes at every site and stops if they don't match:

    python3 tools/mkpatch.py OPUS.EXE OPUS-Y2K.EXE

## Testing

`tools/test_emu.py` loads the original and the patched OPUS.EXE into a 16-bit x86
emulator ([unicorn](https://www.unicorn-engine.org/)) and runs the actual Opus routines
side by side. The emulator applies the program's relocations, loads overlays the way
PLINK86 does, and fakes the DOS date and time.

    python3 -m venv .venv && .venv/bin/pip install unicorn
    .venv/bin/python tools/test_emu.py original/OPUS.EXE bin/OPUS.EXE

It covers the message date normaliser for FTSC and SEAdog dates (1999, 2000, the 2000 leap
day, 2007, 2026, 2079, 1980), the `%Y` date formatter, the four overlay display sites and
all file date styles.

**Not yet tested on a real system**: the patched program has not been run as a live BBS
under DOS with the clock set past 2000. Keep a copy of the original OPUS.EXE.

## Limits

- 2-digit years are read as 2000–2079.
- From 2100 the 2-digit displays show three digits. The DOS date format ends in 2107.
- Opus also has a separate year-2038 limit in its time handling.
- Only `OPUS.EXE` was checked. The 1.79 utilities (OEVENT, OFARE, OUDL, OPUS-FAM, PTIC,
  PHATCH, USERNDX, NACL, CAYENNE, SPICE) may have similar bugs.

## Licence

Opus-CBCS is copyright Wynn Wagner III. Its licence allows free distribution, but
it must never be sold or distributed for money. This patched copy is under the same terms.
The patch tools in `tools/` are free to use. The software comes with no warranty;
in the words of the Opus manual: "if you break it, you own all the parts."
