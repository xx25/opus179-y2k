# Opus-CBCS 1.79 Y2K fix

A binary patch for **Opus-CBCS 1.79** (DOS BBS, 1997), which has several year-2000 bugs.
There was never an official Y2K update for Opus. 1.79 is the last release.
The original Opus software is at <https://www.sentry.org/~trev/opus/>.

`bin/OPUS.EXE` is the patched program. It replaces `OPUS.EXE` from `oexe179.zip`.
The 1.79 utilities were checked too, and `bin/` has patched copies of the ones with
year bugs (see [The utilities](#the-utilities)). Everything else in an Opus 1.79 install
stays as it is.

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

## The utilities

Every program in `outil179.zip` was checked, plus the January 1998 builds of PTIC and
PHATCH (`ptic179.zip`, `phtch179.zip`). The check looked at every place a program works
out a year: every DOS date taken apart or put together, every `+ 80`, `+ 1900` and
`+ 1980`, every date format string. OPUS-FAM's and SPICE's overlays were included.

| Program | Result |
|---|---|
| OPUS-FAM | **Damaged file dates.** Patched |
| OFARE, OUDL, PTIC, PHATCH, CON2, CONFILE | 3-digit years in the record dump. Patched |
| OEVENT, USERNDX, NACL, CAYENNE, SPICE | No year bugs. Not changed |

**OPUS-FAM** (file area manager):

| # | Where (file offset) | Bug in 1.79 | After the patch |
|---|---|---|---|
| 1 | `0x6c99` `show_date`/`print_date` formats (`of_date.c`) | `yy` printed the year as `tm_year` cut to 2 characters: 2000 shows as `10`, 2026 as `12`. `yyyy` was right | `00`, `26`. Any other number of `y`s gets the full year cut to that length, as `yyyy` did |
| 2 | `0x31ced` file edit screen, date text to DOS date (overlay 7) | The year was stored as yy − 80, so `01-01-00` became 1980 and `11-27-26` became 2054 | 00–79 means 2000–2079, 80–99 means 1980–1999. A blank date stays blank |
| 3 | `0x31be3` file edit screen, date check (overlay 7) | `29-02-00` was refused: a year divisible by 4 was leap unless it was 00 | 29 Feb 2000 is accepted |

Bugs 1 and 2 together damage data without the sysop doing anything wrong. The edit
screen fills its date field with bug 1's text and reads it back with bug 2 when the
entry is saved. So editing just the description of a file from 2026 rewrites its date as
2040, and a file from 2000 becomes 2038.

**The record dump.** OFARE, OUDL, PTIC, PHATCH, CON2 and CONFILE link in the same
routines, which print a file database entry's dates as `mm-dd-yy  hh:mm:ss` with the year
as year − 1900: `11-27-100`, `11-27-126`. Not every copy is used:
- OFARE calls one of its copies for its lists. The date lines are written for zero-length
  entries and entries with a bad date (`BADDATE.LST`). Missing and orphan entries get no
  date.
- PTIC and PHATCH call one of their copies each.
- No caller was found for the other copies, including all of those in OUDL and CONFILE.

All copies were patched to print a 4-digit year: `11-27-2026`. This makes the year 2
characters wider. A 2-digit year needs a new routine, but a 4-digit one needs only the
constant and the format string changed. Every copy prints with `printf` or `fprintf`,
not into a fixed buffer. CON2 and CONFILE convert an Opus 1.70 file database once, but
they were patched as well.

Already Y2K-safe, so not changed:
- OEVENT, NACL and CAYENNE have no year arithmetic of their own. Their only date code is
  the C runtime's.
- USERNDX only indexes user names.
- SPICE (root and all 17 overlays) has no DOS date code. Its only date output is the clock
  (`%4d/%02d/%02d`), which is right.
- Where the utilities store today's date (OFARE, PTIC, PHATCH, CON2 and OPUS-FAM's "set
  to today") they compute `tm_year − 80`, which is right after 1999. OFARE's bad-date
  check compares DOS dates, which is also right.

How the utilities were patched:
- Every patched file has the same size as the original. No new code was added. The dump
  fix changes `add ax,80` to `add ax,1980` and `%02d` to `%04d`. The OPUS-FAM fixes
  rewrite their routines in place.
- OUDL, CON2 and CONFILE are compressed with Microsoft EXEPACK. EXEPACK only compresses
  runs of a repeated byte, so the patched bytes are stored as-is in the packed file. They
  were patched there, and the files are still packed. `tools/exepack.py` unpacks them to
  find the bytes and to check the result.

`tools/mkpatch_utils.py` patches all of them from a directory holding the originals. It
checks each file's size and MD5 and the original bytes at every site:

    python3 tools/mkpatch_utils.py original/ patched/

| File | Size | Original MD5 | Patched MD5 |
|---|---|---|---|
| `OPUS-FAM.EXE` | 258551 | `15001d2cc920aaefc4545587edbc268b` | `323523abc6f9c410d31e5bab46d5f4fa` |
| `OFARE.EXE` | 58043 | `8d0178448099ca1c0f3f5082d530caab` | `ab925057841825dea94dfcb41c8ed31f` |
| `OUDL.EXE` | 33710 | `c5b71958bc2a879e44e800ce2ed50b5e` | `d020a988ea74c316a263e6cafb42efc5` |
| `PTIC.EXE` | 69606 | `8d24d832648daecf264205545de1d10a` | `041347945b41a2420ab05fb21ec0de27` |
| `PHATCH.EXE` | 110780 | `80a34d43defe4b6134749b5346bae5f6` | `bb5103cebd8e51e64d43468c8ca0d011` |
| `CON2.EXE` | 80230 | `a37aa72ad76825c1ec834163007c7be4` | `917ad7b97b5456ee6c9c25c409d8bf0a` |
| `CONFILE.EXE` | 52846 | `f80ae1f41bd1cec66b2e1589eab86f4c` | `998fbf903b0aa7c96d1e0da7868b08db` |
| `ptic179.exe` (1998-01-29) | 54483 | `a293fa7d60e9037c0407088269da2fdb` | `228636405fa07db85719b576d85d7512` |
| `phtch179.exe` (1998-01-29) | 57771 | `c55bdffde20ed01fb794ecd1704ec1e5` | `6ac6e8d3f024c2a96c61945c1e7785fc` |

The rest of `outil179.zip` (UNCON179, help and doc files), CHAT in `oexe179.zip` and
UNCON180 have no dates. FLU (`flu165.zip`) is in some copies of the 1.79 set, but it is
Bengt Johansen's program, not part of Opus. It prints years mod 100 and its header with
4 digits, which is right.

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

`tools/test_utils.py` does the same for the utilities. It needs capstone as well
(`.venv/bin/pip install unicorn capstone`):

    .venv/bin/python tools/test_utils.py original/ bin/

For each record dump it runs the program's code from the date up to its `printf` call.
Then it reads the format and the month, day and year from the stack. For OPUS-FAM it
loads the root and overlay 7 with their relocations and runs:
- the date formatter with `mm-dd-yy`, `yy-mm-dd`, `dd-mm-yyyy` and `yyy-mm-dd`;
- the edit screen's date packer and its 29 February check;
- the edit-screen round trip: a file date is turned into the field text and read back,
  for 1999, 2000, 2026, 2079 and a blank date.

It stops with an error if a patched result is wrong.

**Run as a live node** in a FidoNet test zone, under DOSBox on the 2026 clock:
Opus 1.79 with the patched OPUS.EXE and utilities, oMMM 1.70 (not patched) as its
netmail packer, and two ifmail points. A netmail and an echo message sent from one point
to the other arrived with their real dates. With the original OPUS.EXE both arrived dated
1969, because the year Opus and oMMM wrote was `1066`. Opus stored the echo message's
`01 Jan 26` as it came, with DOS date 2026-01-01, where the original stored
`01 Jan 106 00:00:0` and 2006. That run used only the message date paths. The utilities
were tested in the emulator only. Keep a copy of the original files.

## Limits

- 2-digit years are read as 2000–2079.
- From 2100 the 2-digit displays show three digits. The DOS date format ends in 2107.
- Opus also has a separate year-2038 limit in its time handling.
- OPUS-FAM's edit screen reads every date back when an entry is saved. A file dated
  2080–2107 shows as `80`–`99` and is saved as 1980–1999.
- OPUS-FAM has two leap-year bugs that are not about Y2K, and were not fixed:
  - After any date in a leap year has been checked, the edit screen accepts 29 February
    in every year until OPUS-FAM is restarted.
  - The "new files since" cutoff (`0x351aa`) counts February as 28 days in every year.
- Other programs from the Opus era (oMMM, TICK, HATCH, FLU, ...) were not checked.

## Licence

Opus-CBCS is copyright Wynn Wagner III. Its licence allows free distribution, but
it must never be sold or distributed for money. This patched copy is under the same terms.
The patch tools in `tools/` are free to use. The software comes with no warranty;
in the words of the Opus manual: "if you break it, you own all the parts."
