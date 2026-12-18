# RE-005 #3912 · OutcomeDeployOperation equality at 0x5432280

Action-wire, Linux x86-64 node #115, ELF virtual addresses,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 57aeb6ae74. The question is whether the third caller of the
[settlement set equality function](../RE-005-i3912-settlement-iterator/)
is another instance of the 13-variant outcome operation comparison.

## Evidence

The [validator equality](../RE-001-node115-alt-vote-ordering/) at
0x54330d0 ends one arm at 0x54331d6 with e9 a5 f0 ff ff, a tail jump
to the complete .text FDE [0x5432280, 0x5432724). The 13 signed words
at 0x9243e4 resolve to the compiler switch offsets in [census.json](census.json).
Entries four and six share the string and index comparison at 0x54322c9.
The set call at 0x54324b7 follows a question index comparison at +0x38
and uses set pointers at +0x40. The settlement arm at 0x54323fd
compares an index at +0x98 and text before calling the name pair
comparison at 0x5432467.

The final table entry reaches 0x5432322. It rejects unequal lengths at
+0x18 and returns true on equal zero lengths. Otherwise it advances two
pointers by 0x16 per element. Byte comparisons at 0x543234b and 0x5432359
precede 16-byte and 4-byte comparisons. A mismatch reaches the false
return at 0x543271a. This fits the variant, allowed flag and 20-byte
address layout of SetSubDeployerInput. Field names and original source
control flow remain inferences.

## Implementation and comparison

The locked MIT [ordering probe](../RE-001-node115-alt-vote-ordering/)
at 57a0c0064164676723a35b5166805a771190a822 with the existing
[outline patch](../RE-005-outcome-eq-4e0a200/outline.patch) builds the
1,093-byte comparison seen at two lower addresses. Its subdeployer
vector comparison stays out of line. [SubDeployers](subdeployers.rs)
uses a length check and an indexed while loop. The selected builds
agree on all 1,188 compiler bytes, the relocation records and linked
frame programs. The CIE and CFI instructions including padding match
the target. Frame addresses and CIE pointers are excluded. No LSDA.

One relocation-qualified FDE, zero raw-equal. [bodies.bin](bodies.bin)
is the unplaced object code. 1,087 raw bytes and 1,084/1,084 fixed
bytes agree. The 26 four-byte ELF RELA fields have addend -4. The
[comparator](census.py) checks each decoded destination against a
recorded VA, checks the PC32 switch entries, resolves 13 GOTPCREL
references to bcmp at 0x64df9f8 and checks the 12 PLT32 edges. This
uses observed addresses and makes no linker placement prediction.
Truncation, extension and flipping the low bit of each individual
target byte all fail. [Offline output](offline.log) gives the sizes.

Eight distinct direct helpers match this build outside their own
relocations. The two calls to 0x4e07d10 have an 863-byte local L1Map
comparison against 425 target bytes. The comparison at 0x5241290
has 1,344 against 1,419. The verifier separately checks the
[48-byte entry model](../RE-001-i3914-l1-map-eq-and-cmp-wave2/)
and the settlement equality packet against those FDEs. The entry
stride alone cannot establish nominal key and value types. These
checks add no helper or twin credit.

## Reproduce

From repository root on Linux x86-64, Python 3.12, binutils 2.42,
Rust 1.95.0, edition 2024, locked offline release build, ThinLTO,
overflow checks enabled. All output directories must be fresh for
the builds. No captured binary or probe execution.

```sh
d=research/work-items/RE-005-i3912-outcome-eq-upper
for mode in a b derived; do
  bash "$d/build.sh" work/upper14-$mode "$mode"
done
python3 -B "$d/census.py" work/upper14-{a,b,derived} >work/replay14.log
diff -u "$d/offline.log" work/replay14.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5432280 --stop-address=0x5432724 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x54331d6 --stop-address=0x54331db artifacts/node/115/hl-node
objdump -r work/upper14-a/release/deps/*vote_ordering*.o
```

Use `--write` on the census command to regenerate the records and
`--register` for the action-wire shard. Run `make catalogue`,
`python3 tools/byte_window_overlaps.py` and `make verify catalogue-check`.

## Limits

The two alternate comparisons leave same-build helper identity open.
System bcmp, recursive map iteration, global placement and whole-ELF
identity remain open. No vtable dispatch was seen. No gate change.
Next trace the iterator selected by the 48-byte entry comparison
and check the string pair element comparison in that loop.
