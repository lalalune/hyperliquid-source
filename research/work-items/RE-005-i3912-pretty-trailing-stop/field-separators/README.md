# RE-005 #3912 · Six trailingStop field separators and their shared panic edge

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source 0e326903e7382c14faed3c23ac8574a21d969ba0.
Static ELF VAs. The caller at 0x36b1558 reaches the writer FDE
[0x46d4190,0x46d4bfb). Table offsets are decimal from its start.

## Evidence

Earlier key-state traced the compound tag and activation-paths began
after the last separator. This comparison checks all six joins from
the key literal through committing the two separator bytes.

| Field | Key setup (76 bytes) | Reserve (33 bytes) | Rejoin |
|---|---:|---:|---:|
| asset | 105 | 1752 | 163 |
| isBuy | 258 | 1825 | 316 |
| sz | 428 | 1858 | 486 |
| reduceOnly | 588 | 1972 | 646 |
| retracement | 758 | 2005 | 816 |
| activationPx | 1472 | 2038 | 1530 |

Each call to 0x4713ba0 passes rsp and the named slice. If byte
[rsp] equals one, each JE reaches +1727 before reading the writer.
The 25-byte block passes a 40-byte unreachable message and location
0x6493ad0 to 0x1680e60 via 0x64df730. This checks the edge only.
Ordinary state 00 02 in ../key-state excludes it. Panic metadata
still differs in path hash and line (664 vs 685, column 42).

Otherwise the serializer comes from [rsp+8]. The first four sites
use rbx/r14 for serializer/Vec, then r14/r15 and finally r15/r14.
For valid length at most capacity, unsigned remaining space 0 or 1
calls 0x43bd910 with (Vec, length, 2, 1, 1), then reloads length.
Exactly two spare bytes skip reserve. Each rejoin loads the current
buffer before the little-endian 0x203a store and commits length + 2.
At +1548 this supplies the activationPx Option test with r13 intact
under the SysV callee-save contract.

## Reproduce

From root with rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. Reuse the parent ordinary ThinLTO builds
as here or create them once using the locked offline profile.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
cmp "$d/driver.rs" work/i3912fresh/ordinary/driver.rs
cmp "$d/driver.rs" work/i3912repeat/ordinary/driver.rs
PYTHONPATH=work/esc-libs python3 -B "$d/field-separators/replay.py" work/i3912fresh work/i3912repeat | diff -u "$d/field-separators/offline.log" -
```

## Implementation and comparison

Both objects, links and relocation lists agree across builds. Each
key block matches 69/76 raw, each reserve 29/33 and panic 13/25.
Total 601/679 raw and 679/679 after evaluating 21 signed disp32
fields from the Rust object using observed destinations minus field
VA minus four (PC32, PLT32, GOTPCREL). Local branches stay raw.
offline.log includes both disassemblies, references and differing
offsets. All 5432 individual bit changes per image fail the placed
comparison, including changes inside displacement fields.

These disjoint spans lie inside an existing comparison. No new
registration, helper identity, independent layout, complete writer
or gate claim. Next compare the boolean literal selection and
capacity joins following isBuy and reduceOnly.
