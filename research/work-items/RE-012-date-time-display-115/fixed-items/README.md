# RE-001 #3906 Foundation fixed text through timestamp conversion

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base c5a7ea25233dd928a6cebc4a4f40bd728e51c848. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: src/node115-date-time-display/src/fixed_items.rs extends
parsed-record from initialized fields to UTF-8. The existing RE-009 canonical
reader excludes alternate spellings. This path accepts signed extended years,
variable widths, whitespace around separators and truncation after nine
fraction digits. It checks lexical ranges before trailing input and calendar
validity afterwards. A leap second survives in the nanosecond word.

Runtime logs: [offline.log](offline.log) records FDEs, bytes, versions, hashes
and RELATIVE rows. Text file offsets equal VA minus 4096, data.rel.ro minus
8192. At 0x15711c0 the scratch begins at rsp+16, with absent option tags
and weekday 7. 0x1571285..0x15712a0 binds the 18 items at
[0x6405668,0x6405818) to 0x1620be0. See foundation-chrono-parse-internal-115
for the interpreter and setter analysis. Tags 4,2,0,5 here select numeric,
trim, literal and fixed fraction. A null remainder forwards its error.
Nonempty success becomes 5 before conversion. The non-null empty remainder
takes 0x15712c2 (EDX zero) and slot 0x64e1260 to 0x1627e60 regardless of
offset presence. Success stores 12 bytes at +4 and zero at +0. Failure
calls 0x15b1080 with the error byte then stores its word at +8 and one
at +0, preserving +4..+7. The callback models this opaque allocation.

## Reproduce

From root follow parsed-record/README.md to populate the detached locked
Chrono 0.4.38 oracle at 032dcdc728070efc9ea050cee973f3eaa17ff1e7.
Use its b, p and s variables (s ends in /src). Only local builds execute.

```bash
d=$p/fixed-items
python3 "$d/compare.py" | diff - "$d/comparison.json"
cp -r "$d" "$b/$p/"
cp "$s/fixed_items.rs" "$b/$s/"
(cd "$b" && python3 "$d/replay.py") | diff - "$d/offline.log"
```

Test results: 251062/251062 full output comparisons against the local
FromStr oracle and target flag table, including prefix truncations, inserted
ASCII and Unicode characters and poisoned error tails. No conflicts, missing
or bad-format errors reached. Mutated body and item hashes rejected.
Rust 1.95.0 edition 2024 -O -C overflow-checks=yes, repeated objects equal.
[comparison.json](comparison.json) retains the 80-byte entry including its
separate parse call versus the 350-byte target. No masks, aligned comparison,
registration or gate. No general interpreter or allocation equivalence.
Next resolve the error dispatch and the sibling tagged output.
