# RE-001 #3929 · JSON Action token tables and buffered dispatch

Node #115 Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e58ad0fd68. Which entries of the two JSON Action tables
move when the cleanup paths differ? Can the same build place the
ContentDeserializer dispatch referenced by another registered Action reader?

## Observations

ELF VAs. Data addresses are also file offsets. Each pair of LEAs
addresses two bases in one complete compiler section. The code
lengths agree with complete registered FDEs and STT_FUNC extents.

| Consumer | Code bytes | LEA offsets | Data VAs | Entries |
| --- | ---: | --- | --- | ---: |
| 0x2bd34f0 | 11126 | 210, 1131 | 0x609a2c, 0x609ab0 | 33 + 92 |
| 0x36bf4f0 | 11072 | 210, 1127 | 0x79a7fc, 0x79a880 | 33 + 92 |
| 0x3960480 | 5179 | 23, 573 | 0x7a45c8, 0x7a4620 | 22 + 22 |

In both readers, +196 starts `44 8d 47 a5 41 83 f8 20 0f 87`.
Subtracting 91 and branching above 32 leaves the inclusive range
91 through 123. The indexed load, addition and indirect jump at
+217 use the first base. Function-relative byte offsets follow.

| Input | 0x2bd34f0 | 0x36bf4f0 |
| --- | ---: | ---: |
| [ | 227 | 227 |
| f | 1395 | 1391 |
| n | 1576 | 1572 |
| t | 1246 | 1242 |
| { | 591 | 589 |
| Other 28 in range | 525 | 523 |

These five exceptions are consistent with the JSON array, false, null,
true and object starts. They establish dispatch only. Each second
table has 92 distinct destinations. The second reader is 54 bytes
shorter. Of its case destinations, 70 move back 54 bytes, 17 move
back 29 bytes and five move back four bytes. A uniform translation
would fail for at least 22 slots.

The [other reader](../RE-001-node115-action-reader-rodata/) at 0x36b8c90
calls 0x3960480 at operand +79. In that callee, the first 22 entries
reach 22 different instructions. The next 22 reach seven other
instructions, with 14 going to +2368. The pairs at indices 12–13
and 14–15 both select +589, +638. This section retains foundation
allocation with vendored-crates dependency. The JSON sections belong
to action-wire.

## Implementation and comparison

The [build](build.sh) runs the existing [JSON probe](../RE-005-i3912-json-action-readers/)
with its locked offline dependencies, serde_json 1.0.152, 16 codegen
units, overflow checks, ThinLTO and path remapping. Upper supplies the
second and third sections, ref supplies the first. Including lower
between them added zero sections. The probe configuration is sufficient
for the comparison. Original compiler options remain unknown.

[Replay](json_tables.py) checks all three unlinked code hashes and
uses the [existing comparator](../RE-001-node115-decoder-switch-rodata/tables.py).
Only four-byte code relocation kinds 2, 4, 9, 41 and 42 are allowed.
LEAs give placement. Each signed PC32 is the function VA plus compiler
symbol offset plus addend minus word VA. All 294 destinations are
local instruction starts in both Capstone and objdump. Using only the
first base would misdirect 206 cells. The [placed sections](linked.bin)
in VA order match 1,176 bytes with no masks. Four-byte shifts either
way and single-bit changes at the first, middle and last bytes fail
in every section. [Records](records.json) include the six raw LEAs
and compiler hashes. Legacy symbol hash suffixes are omitted.

## Reproduce

From repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12, Capstone 5 and GNU binutils 2.42. Compare both fresh
builds against the [offline log](offline.log). Initial registration
used `--discover --register` and catalogue generation.

```sh
p=research/work-items/RE-001-node115-action-json-rodata
for out in work/json-action-a work/json-action-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/json_tables.py" "$out" >"$out/check.log"
    cmp "$p/offline.log" "$out/check.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

No execution, independent final link, code, unwind, helper closure,
vtable or gate claim. Next compare the u8 dispatch at 0x609d90.
