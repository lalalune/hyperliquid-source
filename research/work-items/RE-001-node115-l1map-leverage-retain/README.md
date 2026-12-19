# RE-001 #3906 · Which asset entries survive L1Map retention?

Foundation, node #115 Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 5b75fa47b9 plus the [spot retention methods](../RE-001-node115-l1map-spot-retain/).
One new range. This joins the [tree extraction](../RE-001-leverage-prune-38789d0/)
and [ring predicate](../RE-007-node115-risk-leverage-default/) evidence.

## Evidence

All addresses are original ELF VAs. In [0x3ec0880, 0x3ec09e7) the
loop copies 20 bytes from +0x80 and +0x90, calls 0x3cea900 at
0x3ec08df and advances by 0x98. The callee stores two capture words
at rsp+0xb0 and rsp+0xb8 and tests the representation at +0.
The compact branch calls 0x454f450 at 0x3cea9a2. That helper calls
0x448b970 at 0x454f4dd and 0x454f5aa. The latter function checks
words +0x30 and +0x10 before calling 0x420adb0 at 0x448b997.

The tree branch iterates 0x38789d0 at 0x3ceab26. The extraction step
contains the same tests and calls 0x420adb0 at 0x3878ab4. Thus the
two paths remove a row only when both words are zero and the leading
value equals the metadata default. The tag and u32 at +4 must match,
and tag one additionally compares the word at +8. The two branches
call the same collector 0x3db0ea0 at 0x3ceaa36 and 0x3ceabb5 when
a tree has fewer than 32 remaining rows. Both cleanup loops step via
0x390eca0. The exceptional path also installs the collected rows.

## Implementation and comparison

[leverage.rs](leverage.rs) models the 72-byte row with a u64 key and
64-byte AssetEntry. The names, user address type, and significance of
the two words are inferred. The checker stages the same generic methods
as spot retention and derives PartialEq on the [asset model](../RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs).
Its tier lookup uses an empty fixture. Tests exercise both storage
forms, mismatched tags, u32 and isolated amounts, and high-bit values
that skip metadata lookup. They do not validate a production tier lookup.

The only new window is [0x3cea900, 0x3ceaca6). Both compiler variants
give identical 934-byte root text with 909 raw equal bytes and 906/906
equal outside seven four-byte PLT32 fields, addends -4. Only this FDE
matches after excluding the fields. The checker places all destinations
and requires exact equality, validates the unwind import and personality
slot and checks the 32-byte CIE and 32-byte LSDA. The target FDE is
84 bytes. The object has four additional trailing DW_CFA_nop bytes.
No vtable operand occurs in the root.

| Build | Additional complete comparisons after placement | Remaining mismatches in bytes, object / target |
|---|---|---|
| outlined predicate | ring 672, predicate 93, collector 753 | extraction 556/662, step 958/938 |
| ordinary predicate | extraction 662, predicate 93 | ring 884/672, step 958/938 |

Each variant has two identical clean builds. Neither closes both paths
in one object set. The checker binds the ring's assertion text and
Location and ties the root operands to each variant's own symbols.
All helpers are controls only. [census.json](census.json) preserves
target bytes, placements, mismatches, source offsets in [bodies.bin](bodies.bin)
and unwind records. A negative build moving the second test from +48
to +56 changes predicate byte 3 and extraction byte 180 while retaining
the outer text. Further controls reject a shift, both extent errors,
single bit corruption at every byte, wrong symbols, kinds and addends.

## Reproduce

Run at repository root on Linux x86-64 with Python 3, pyelftools,
Capstone 5 and rustc +1.95.0. The checker stages entry.rs and invokes
`rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --crate-name=entry entry.rs --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=true -o libentry.so`.
It reads saved objects. The outlined build adds `--cfg outlined`
and the control uses `--cfg tail`. Only Rust tests execute. Initial
generation used census.py --save and register.py --write.

```sh
p=research/work-items/RE-001-node115-l1map-leverage-retain
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for pair in '3ec0880 3ec09e7' '3cea900 3ceaca6' '454f450 454f6f0' '448b970 448b9cd' '38789d0 3878c66'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

## Remaining gaps

Next compare a separate metadata rlib to test whether the two helper
layouts coexist under different inlining decisions. Full helper closure,
tier selection, final link state and runtime behavior remain open.
No gate change.
