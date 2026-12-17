# RE-001 #3906 Foundation civil calendar precedence

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working tree 536c682db4e0302ca61a4ac26ace10508557472b.
Locked oracle base 032dcdc728070efc9ea050cee973f3eaa17ff1e7.

## Evidence

Change types: non-ui

Proof of change: The ordinal resolver could only check a supplied month.
Independent MIT src/node115-date-time-display/src/civil_stamp.rs now
constructs calendar dates and checks redundant day, ordinal and weekday
constraints on both passes through parsed_stamp::convert.

Runtime logs: [offline.log](offline.log) includes unmasked ELF VA bytes,
readelf FDE ranges, compiler versions, hashes and outcomes.
In [0x1627430,0x1627af5), 0x16276a5 tests month and day presence
before branching to the ordinal path. Month above 12 or day above 31
fails directly. The signed byte at 0x46c2a8 indexed by
64*month + 2*day + common selects failure for zero, otherwise its
subtraction yields twice ordinal plus common. The call at 0x162777d
uses RELATIVE slot 0x64e0bc0 to 0x162ab10. ISO fields are absent here.
At 0x1627a94 the weekday byte at +160 uses sentinel 7 and otherwise
must equal (ordinal + low three flags) modulo 7. The call at
0x1627ad5 reaches [0x1627be0,0x1627c66) to compare supplied ordinal.
Thus invalid complete dates yield range, inconsistent extra fields
yield conflict. With only an ordinal and day, +108 instead constrains
the decoded day at 0x1627bd1. Weekday is then checked at 0x1627d34.

## Reproduce

Test results: The shared node115-base locked build failed on main with
"cannot update the lock file" after 41190e80a added default dependencies
to latency-ema-projection. Keep that unrelated lock unchanged. Reproduce
from repository root using the original locked graph in a fresh directory.

```bash
base=work/foundation-ordinal-replay
git worktree add --detach "$base" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
mkdir -p "$base/work"
p=research/work-items/RE-012-date-time-display-115
s=src/node115-date-time-display/src
cp -r "$p"/{ordinal-stamp,civil-stamp} "$base/$p/"
cp "$s"/{ordinal_stamp,civil_stamp}.rs "$base/$s/"
(cd "$base" && python3 "$p/civil-stamp/replay.py") | diff - "$p/civil-stamp/offline.log"
```

The epoch-fallback driver builds only offline locked Chrono 0.4.38 and
local Rust with rustc 1.95.0 edition 2024 -O -C overflow-checks=yes.
Two identical objects. 166,400 target table checks across years -200
through 199 and 1,336,072 differential timestamps passed. Includes
invalid zero dates, excess fields, extreme years, contradictory weekdays,
ordinal disagreement and epoch retry. Corrupt table/body digests rejected.
make verify passed on the working tree. make catalogue-check reported
stale root README.md. No shared files changed.

No new compiled target match, registration or gate requested. Logical fields
only. ISO helper internals, week dates, split years and whole-node identity
remain open. Next test the missing-century pivot and split year conflicts.
