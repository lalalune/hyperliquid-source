# RE-001 #3906 · Which key joins the 304-byte row and the unit-key map?

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f69ed346ca. Static analysis and independent Rust tests only.
No gate change.

## Observations

The two complete .text FDEs have separate entries in the foundation
inventory. [census.py](census.py) decodes each direct caller from its own
FDE start and checks the E8 displacement. Indirect callers remain open.

| VA interval, end exclusive | File interval | Direct call sites | Raw | Outside fields | LSDA |
| --- | --- | --- | ---: | ---: | ---: |
| 0x4db49d0..0x4db4c0c | 0x4db39d0..0x4db3c0c | 0x59884d4, 0x59b0a79, 0x59c1ee1 | 506/572 | 496/496 | 80 |
| 0x4db6240..0x4db63a4 | 0x4db5240..0x4db53a4 | 0x5980313, 0x59aaf99, 0x59ae3a1 | 313/356 | 308/308 | 56 |

At 0x4db4a2a the code compares adjacent 304-byte rows via 0x4e08ed0.
Equality writes the rejection tag 0x8000000000000001 and drops the key
via 0x5b212e0 and the value at +240 via 0x5b12c20. For 2–20 rows the
sort at 0x53e7af0 calls 0x542ad20. For 21 or more the sort slot
0x64e8190 resolves to 0x37027b0. Nonempty distinct rows go through
0x51634b0. The empty branch shrinks the ring at 0x58020c0.

At 0x4db6261 the second constructor splits lengths below 2. Zero goes
through 0x5806b90, one through 0x515fb50 with end pointer start+272.
At 0x4db6307 lengths 2–20 reject immediately. Lengths >=21 first sort
through 0x64e8150 then reject. There is no adjacent comparison here.
0x5b4e850 calls 0x5b17d00, which tests the low word (32 bits) against
134 and otherwise drops the field at +0 via the same 0x5b212e0.
The map at +240 uses 0x585dd60 for ring cleanup and a 304-byte stride.
0x5b12c20 in turn tests two map tags 32 bytes apart, with allocation
multipliers 32 and 20.

## Inference and comparison

[rows.rs](rows.rs) specializes the independent alt-l1map-bulk algorithm
with the [vote ordering types](../RE-001-node115-alt-vote-ordering/).
VoteGlobalAction explains all three dispatchers in the same build.

| Role | VA | Raw | Fields | Table VA | Entries |
| --- | --- | ---: | ---: | --- | ---: |
| PartialEq | 0x4e08ed0 | 2560/2691 | 37 | 0x9158f8 | 113 |
| Ord | 0x542ad20 | 3366/3504 | 40 | 0x923f44 | 113 |
| drop | 0x5b212e0 | 705/817 | 32 | 0x93da90 | 110 |

The comparison checks compiler table relocations against instruction
boundaries and all 336 signed target offsets. A unit key explains the
second rejection path. The optional vote, nested map and paired values
are layout hypotheses. A simpler local enum also reproduced both
constructor bodies during exploration, but its equality, ordering and
drop lengths were 1463, 997 and 984. Only the typed rebuild is retained.

[census.json](census.json) binds the two bodies and 51 distinct helper
addresses. 34 helper FDEs qualify, including 0x4cb6b80 (2403/2596 raw,
2400/2400 outside fields), three assertion strings and four node.rs
Locations. No helper or twin registration. Duplicate compiled bodies
among vector and tuple drops do not establish unique source functions.
The two roots alone give 819/928 raw and 804/804 outside 31 fields.
Only four-byte PC32, PLT32 and GOTPCREL operands with zero placeholders
and addend -4 may differ. Each target destination, operand instruction,
CFI program and LSDA is checked. The vote FDEs exceed the older packet's
256-byte read, so the local adapter reads the length-prefixed record.
Only trailing zero CFI padding and link-specific pointers are separated.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3 with Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Direct rustc builds use the existing
base-types source and composite-rows driver, 16 codegen units, ThinLTO,
opt-level 3 and overflow checks. [offline.log](offline.log) includes
commands, operand bytes and negative controls.

```sh
p=research/work-items/RE-001-node115-l1map-tagged-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Two clean builds must agree. Tests check sizes, offsets, empty and
singleton branches, duplicates and distinct inputs across 20/21 and
64/65. Allowing small rings changes lengths to 262 and 588. Every
qualified extent rejects a one-bit change at every byte, a missing
first byte and an extra byte. Regeneration uses census.py --write,
register.py --write on a clean registry and make catalogue.

## Gaps

Seventeen helper comparisons remain open. The four long sort entries
have the expected length but different bytes. The paired drop at
0x5b12c20 is 154 vs 362 bytes and 0x5b17d00 is 184 vs 276. Neither
0x4d574e0 nor 0x4d08d80 matches. Descendants of the three dispatchers,
imports, personality implementation, final placement and whole-program
identity remain open. Next test the 32-byte inner key/value split
against the 0x51e48d0 iterator called from 0x5b12c20.
