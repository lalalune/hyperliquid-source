# RE-001 #3906 Foundation parsed timestamp record handoff

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 7866cffb90d4575e315bbed634beef16c34b4cb6. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: Previously the caller required logical fields and a separate
store. src/node115-date-time-display/src/parsed_record.rs takes one initialized
snapshot plus effective offset and writes the result in place. It connects
Weeks, Iso, Split, Civil, the clock and the epoch retry through Weeks::convert.
An epoch of zero with effective offset -1 yields the last second of 1969
even with a stored offset of 12345.

Runtime logs: [offline.log](offline.log) includes complete FDE bytes, static
ELF VAs (text file offset VA minus 4096), RELATIVE rows, source hashes,
tool versions and mutation results. At 0x1627e71..0x1627e7c EDX becomes
EBP, RSI becomes R14 and RDI becomes RBX. The first call and retry at
0x1628377 both reach 0x1627430. Its loads at 0x162743e and 0x162754d
read six eight-byte options starting at +16. Month, Sunday, Monday,
ISO week, ordinal and day occupy +64 through +111. Weekday is +160
with sentinel 7. The clock loads at 0x1627e82..0x1627f1d span +112..151.
0x1627f65 and 0x1627f7b select epoch tag +0 and payload +8. 0x1627fba
sign extends EBP for epoch adjustment. +156 is copied during retry,
but does not supply that adjustment. 0x1628181..0x162818a commit a zero
date and one error byte. Success at 0x1628466 or 0x16284a2 writes twelve
bytes. The 168-byte container size includes inferred trailing padding,
checked against the local Chrono layout. Valid option and weekday tags
are preconditions. No raw access to uninitialized memory is required.

## Reproduce

From root use the prior locked offline Chrono 0.4.38 tree for the oracle
to isolate shared lock drift. Only locally compiled Rust executes.

```bash
python3 research/work-items/RE-012-date-time-display-115/parsed-record/compare.py | diff - research/work-items/RE-012-date-time-display-115/parsed-record/comparison.json
b=work/record-replay
git worktree add --detach "$b" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
mkdir -p "$b/work"
p=research/work-items/RE-012-date-time-display-115
s=src/node115-date-time-display/src
cp -r "$p"/{ordinal-stamp,civil-stamp,split-stamp,iso-stamp,week-stamp,parsed-record} "$b/$p/"
cp "$s"/{ordinal_stamp,civil_stamp,split_stamp,iso_stamp,week_stamp,parsed_record}.rs "$b/$s/"
(cd "$b" && python3 "$p/parsed-record/replay.py") | diff - "$p/parsed-record/offline.log"
```

Test results: 1572864/1572864 complete output comparisons passed using
compiler field offsets, two poison fills for absent payloads and output,
eight date modes, 2048 presence/value masks, eight epoch options and six
offsets. Includes leap seconds, invalid fractions, partial clock and date,
contradictory fields and untouched output tails. Corrupted target digests
rejected. rustc 1.95.0 edition 2024 -O -C overflow-checks=yes produced
identical objects twice. [comparison.json](comparison.json) retains full
compiler hex, section offset, hashes and both unresolved GOT references.
The 495-byte entry calls Weeks::convert and parsed_stamp::store separately.
The target FDE [0x1627e60,0x16284c7) spans 1639 bytes. Extent mismatch,
no masks or aligned comparison. Existing Chrono dependency coverage stays
unchanged. No registration or gate requested. Next trace the upstream
offset selection and its missing-field error into this entry.
