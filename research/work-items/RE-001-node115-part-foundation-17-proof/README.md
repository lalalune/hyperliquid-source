# RE-001 #3906 — ISO date fallback in the #115 parsed-date caller

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `fb902e17b6a05d0b0f6a9669987d044804705360`. Independent MIT Rust and offline analysis.

## Question and scope

What happens after the parser selects ISO year/week/weekday and other calendar
fields disagree? RE-012-iso-week-date-115 stops at the constructor. The existing
vendor comparisons cover 1695/1733 caller bytes, 364/384 constructor bytes,
207/219 and 134/134 predicate bytes. The adjacent CE-day constructor at
0x1628f50 has its own catalogue entry and is outside this branch.
No new byte window or gate is proposed. Coordinator xref candidate is the
0x1627922 indirect call and its two conditional validators below.

The no_std lib.rs supplies the typed weekday and constructor. probe.rs is a
std text driver for that constructor. Neither implements this caller. The
new src/node115-iso-week-date/src/parsed.rs uses the library without additional
packages. tests/parsed.rs and check.rs import it by path. An initial lib.rs
export failed make verify because RE-012 pins its digest. The original file is
restored, so the new module is independently compiled with the tests and is
not exported from the library. No prior manifest changed.

## Observations

verify.py checks the zR CIE, decodes signed PC-relative starts and lengths
from four .eh_frame records, pins complete unmasked bodies and walks branch
successors from 0x16278e2 to the shared ret. offline.txt contains that graph
in address order, both predicates and selected constructor instructions.
The three reachable calls in this arm are

* 0x1627922 via RIP slot 0x64e1b50, symbol-free RELATIVE to 0x1628dd0.
  The inputs are R9D OR zero-extended R8B, [RDI+0x5c] and byte [RDI+0xa0].
  Zero R10B, tag [0x58] unequal to one or weekday byte seven bypass the call
  and return 0x201. A zero constructor result returns 1.
* 0x1627934 to 0x1627b00 receives the packed result in ESI. Arithmetic shift
  by 13 yields the civil year. Tags at +10/+18/+20 hex select full year,
  quotient and remainder by 100. Negative years allow neither split field.
  Index (packed >> 3) & 1023 must be below 733. Adding the byte at
  0x46b995 + index to the index gives month in bits 6 up and day in bits
  1 through 5, compared under tags +40 and +68 hex.
* 0x16279f2 to 0x1627be0 follows only a true first predicate. It checks
  ordinal (+60 hex), Sunday week (+48) and Monday week (+50). The weekday
  comes from ordinal plus low three flags modulo seven. The ISO path skips
  the call at 0x16279df. Either predicate failure returns 0x101. Success
  places the packed word in the high half of RAX with low word 0x100.

## Interpretation and controls

Missing, OutOfRange and Conflict name the three observed failure paths.
The Rust API accepts an already resolved optional ISO year and well-typed
fields. It counts civil month lengths and uses the input weekday for both
week origins. The independent vector generator translates the captured
0x46be3b flag lookup, week mask, year adjustment, month offset lookup and
reciprocal week arithmetic. It checks weekday agreement and tests the Rust
result for every valid ISO date in years -200 through 199. Each row also
changes one of eight constraints at a time, supplying a forbidden split
field when the civil year is negative. Separate tests cover absent fields,
invalid week precedence, rollover and negative years. Flipping bit 3 of the
actual call displacement in memory must fail CFG validation below the digest.

These are static expectations. No captured code ran. No claim covers earlier
source selection, reachability of every redundant field combination from
parser input, malformed native tags, panic ABI, full parser or compiler
identity. YearOverflow retains the constructor's checked arithmetic model.

## Evidence

Run from repository root on Linux x86_64 with rustc 1.95.0 (59807616e),
Python with hashlib.file_digest, Capstone 5.0.7 and pyelftools 0.32.

```sh
set -e
p=research/work-items/RE-001-node115-part-foundation-17-proof
mkdir -p work/f17
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-iso-week-date/Cargo.toml --target-dir work/f17/target
python3 "$p/verify.py" >work/f17/replay
cmp "$p/offline.txt" work/f17/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.txt retains the Cargo test lines. offline.txt records 146097 positive
vectors and 1168776 rejected conflicts. The replay builds only independent
Rust with rustc +1.95.0 --edition=2024 -O in a temporary work directory.
