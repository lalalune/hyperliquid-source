# RE-001 #3906 Foundation JSON timestamp reader and error positions

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 97f56afc8752742aebf5622c700c7c013adeae4a. Independent MIT Rust
in src/node115-date-time-display/src/located_stamp.rs.

## Evidence

Change types: non-ui

Proof of change: owned-stamp accepts decoded text and returns zero line and
column. The caller now scans the quoted token and moves its message to a
positioned error. It reuses node115-json-string-scanner and the position
function from node115-json-error-position with a real owning message.
See RE-014-node115-json-string-scanner, RE-014-node115-json-error-position
and RE-002-node115-json-read-positions-link for dependency evidence.

Runtime logs: [offline.log](offline.log) has seven complete ELF FDEs,
text bytes (VA minus 4096), call displacement controls, RELATIVE addends
and versions. [test.log](test.log) is the local differential result.

The whitespace mask at 0x1596218 accepts HT, LF, CR and space. EOF passes
code 5 to 0x1575390, which clamps cursor plus one to input length. The
quote path advances +40 and clears scratch length +16. At 0x159629b
slot 0x64e08f8 selects 0x5c56b60. Scanner tag 2 forwards an error directly.
Otherwise 0x15962c3 passes the borrowed or scratch view to 0x15711c0.
Success copies 12 bytes at +4 and clears the tag. Error passes the owner
through 0x159630f to 0x159ce10 before storing +8 and tag 1.

The latter keeps an existing nonzero line at +24. Otherwise 0x15766c0
loads input, length and cursor at +24/+32/+40, calls 0x5c56920 and
tail-calls 0x5c54800 through 0x64e0b08. That constructor takes the first
24 payload bytes and appends line and column in a fresh 40-byte allocation.
0x159ce36 releases the old wrapper after construction. Thus column measures
original bytes through the closing quote, even for decoded escapes.

## Reproduce

From root with work/ available and the same offline Chrono 0.4.38 oracle
as owned-stamp, run the following. Only local builds execute.

```bash
set -eo pipefail
r=research/work-items/RE-012-date-time-display-115/located-stamp
w=work/located-oracle
git worktree add --detach "$w" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
python3 "$r/replay.py" | diff - "$r/offline.log"
python3 "$r/compare.py" "$w" 2>work/located.stderr | diff - "$r/comparison.json"
tail -1 work/located.stderr | diff - "$r/test.log"
```

Test results: 36864/36864 complete outputs and reader states across every
six-byte whitespace prefix over those four bytes and nine token pairs.
Chrono supplies decoded outcomes and messages, the ELF supplies year flags,
a forward byte walk supplies positions. Includes surrogate pairs, actual
UTF-8, escaped LF, trailing bytes, leap seconds and poisoned padding.
Seven replacements preserve message pointers, seven retained owners bypass
an invalid cursor. Six early stops cover EOF, other tokens and scanner errors.

[comparison.json](comparison.json) retains complete rustc 1.95.0 edition
2024 -O -C overflow-checks=yes sections, hashes and relocations. Duplicate
emissions agree. Reader 395 vs 316, fixup 92 vs 85 and constructor adapter
219 vs 71 bytes differ in extent. The projection exposes separate stop
results and directly constructs the replacement. No normalization, aligned
comparison, registration or gate. Assumes valid reader and allocation.
Scanner errors stop at codes, EOF at code and position, other tokens
before 0x15763b0. Their native output stores, allocator ABI and unwind
remain open. Next resolve non-string token handling at 0x15962ee.
