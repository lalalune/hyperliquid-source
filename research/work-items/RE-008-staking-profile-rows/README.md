# RE-008 #3928 · Constructing validator profile rows

Staking, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4256faeeea. All addresses are ELF VAs with exclusive ends.
Can the concrete types from the [JSON profile readers](../RE-008-staking-json-validator-profiles/)
also explain their common builder, duplicate rejection and both storage paths?

## Evidence

* In the object visitor at 0x2793e30, the instruction at 0x27940b9
  is `e8029d6100`. In the pair visitor at 0x28194a0 the instruction
  at 0x28196f5 is `e8c6465900`. Both call [0x2daddc0, 0x2dadfc2),
  FDE 0x11a365c, LSDA 0x2811d0. The two unplaced visitor bodies agree
  with the prior packet. Both PLT32 fields name the same instantiation
  of L1Map<CValidator, CValidatorProfile>::from_unique_rows.
* The constructor loads the row pointer and length at offsets 8 and
  16. The unsigned comparisons at 0x2dadde6 and 0x2dadf5e bypass
  sorting at lengths 0 and 1, call 0x26c8100 for 2 through 20 and
  use slot 0x64e85f8 for 21 or more. The slot points to 0x36e86b0.
* Starting at 0x2dade0d, the vector loads compare bytes 0..16 and
  16..20 against the next row at stride 112. Two PCMPEQB operations,
  PAND and PMOVMSKB produce the mask compared to 0xffff. An unequal
  pair advances to the next iteration. Equality writes
  `0x8000000000000001` at 0x2dade4c. The cleanup loop tests words
  at row offsets 24 and 48 and conditionally calls through RBP,
  loaded from 0x64df4a0.
* The layout probe compiled against each build's own rlib places a
  20-byte key at 0 and an 88-byte profile at 24. The profile's name
  and description start at 0 and 24 within it. The static None value
  for the 32-byte optional map has the same first word as the equality
  result. This supports the string cleanup and duplicate interpretations.
  Neither padding nor the inactive payload is used as evidence.
* Both callers compare that word in the return slot, at RSP+0x50
  and RSP+0x128 respectively. The equal branches enter 0x27940fd
  and 0x2819739. Each loads the 13 bytes “duplicate key” at 0x5f7454
  and calls 0x2e322d0. The check changes each of the eight layout
  values and the tag separately. All nine changes fail.
* After the scan the unsigned branch at 0x2dadea4 selects the deque
  path through 64 rows inclusive (call 0x24d4180). Above 64 the call
  at 0x2dadecb enters 0x23a6840, the BTreeMap collector. It reaches
  0x1cf7cc0 and 0x2669540 for bulk construction and deduplication.

## Implementation and comparison

The earlier concrete builder measured 525 bytes against 514.
This build uses array_windows for the adjacent-key check and retains
the function pointer in exercise_all. These are sufficient build
conditions. They do not identify the original Rust spelling. The
independent [state model](../RE-008-alt-state-type-decoders/) uses
11 library codegen units, import limit 95, io-drop-ref and an
out-of-line visit_map. See build.sh for the locked build and flags.

Two separate builds reproduce [records.json](records.json). Walk direct
object-defined references from the constructor, stopping at external
interfaces and at a divergent body. Of 14 distinct starts, 13 agree
after placement. The constructor alone has 472/514 raw-equal bytes
and 11 four-byte fields. Across the 13, 5779/6091 bytes agree raw,
5767/5767 agree outside 81 PC32, PLT32 and GOTPCREL fields, and
6091/6091 agree after applying observed destinations to the object.
Each field has addend -4. The packet retains object bytes, target
hashes, instruction bytes, destinations and symbols or data. Placement
uses #115 addresses. It does not predict link order.

The verifier compares complete placed CIEs and FDEs, including 671 CFI
bytes, and 172 LSDA bytes. It checks seven data objects (three assertion
texts and four btree/node.rs locations), dynamic imports and the GOT
pointers. The unwind PLT jump reaches JUMP_SLOT 0x64ee178. Ordinary
predecessors trace 21 register calls, including the copy via RBX to
RAX at 0x1cf8377. Truncated, shifted and opcode-mutated comparisons
fail. Changing one bit at each placed field passes the mask but fails
the complete comparison.

Two sort symbols share a section at 0x26c8100 and count once.
Conversely 0x242ded0 and 0x2de0ab0 have identical unplaced code and
symbol names in different objects, different destinations and distinct
linked hashes. Each is reached through its own caller.

## Limits

The collector calls 0x22c8870, Vec::from_iter over IntoIter.
The concrete object measures 344 bytes against 345, with a 40-byte
stack reservation against 24. Its source and both digests are recorded
without aligned credit. Next isolate the different cleanup call at
the end of this function. GOT pointees, unwind runtime, original type
names, unrelated callers and whole-component identity remain open.
The [foundation comparison](../RE-001-node115-alt-l1map-library/)
already covers the constructor with stand-ins. These are supplemental
typed comparisons at existing windows. No registry or gate changes.

## Replay

From repository root with Linux x86-64, Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use fresh build names. Static
inspection and compilation only. No captured program or probe runs.

~~~bash
b=research/work-items/RE-008-staking
p=$b-profile-rows
for v in a b; do
  bash "$b-wei-reader/build.sh" "w82$v"
  bash "$b-cstaking-reader-paths/build.sh" "r82$v" "work/json5/w82$v"
  bash "$p/build.sh" "p82$v" "work/json5/r82$v"
  bash "$p/layout.sh" "work/json5/p82$v"
done
python3 -B "$p/verify.py" work/json5/p82{a,b} >work/rows.log
cmp "$p/offline.log" work/rows.log
python3 -B "$p/check_rows.py" work/json5/p82{a,b} >work/layout.log
cmp "$p/layout.log" work/layout.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2daddc0 --stop-address=0x2dadfc2 artifacts/node/115/hl-node
~~~
