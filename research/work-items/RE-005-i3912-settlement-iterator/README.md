# RE-005 #3912 — settlement set ordering at 0x51c8e40, equality at 0x5241290 and insertion at 0x51d1c60

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire dependencies under foundation / rust-core and rust-alloc.
Base 57aeb6ae747eefa2f29579a5f2d9e7876922a0ba. This tests the remaining
iterator comparison identified in RE-005-settlement-4d3cf40. The field model
is consistent with RE-001-node115-alt-vote-ordering/src/action.rs.
Both Rust probes are independent. Ordering and equality use the pinned sysroot.
Insertion also uses the locked tikv-jemallocator build from the LiquidateAction packet.

## Reproduce

Run at repository root on Linux x86-64 with fresh output directories.
Python 3.12, pyelftools 0.33, GNU binutils 2.42 and rustc 1.95.0
(59807616e, LLVM 22.1.2). No target or probe execution.

```sh
d=research/work-items/RE-005-i3912-settlement-iterator
bash "$d/build.sh" work/both13a
bash "$d/build.sh" work/both13b
# Reuse work/stable9-control if already built with this command.
python3 research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/stable9-control --build --control
for mode in a b control; do
  bash "$d/insert.sh" work/stable9-control work/ins13-$mode "$mode"
done
python3 -B "$d/census.py" work/both13a work/both13b --insert work/ins13-a work/ins13-b work/ins13-control >work/si13.log
diff -u "$d/offline.log" work/si13.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x51c8e40 --stop-address=0x51c95ba artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5241290 --stop-address=0x524181b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51d1c60 --stop-address=0x51d1f8a artifacts/node/115/hl-node
objdump -r work/both13a/*/*.o work/ins13-a/insert.insert*.o
python3 tools/byte_window_overlaps.py
```

Append `--write --register` to the Python census command to regenerate
the comparison and register through register_census_delta on the owning
shards. Then run `make catalogue`. The build uses edition 2024, opt level
3, overflow checks and three codegen units.

## Evidence

All addresses are ELF VAs. The complete .eh_frame FDE [0x51c8e40,
0x51c95ba) spans 1,914 bytes. Direct calls in the five known
OutcomeDeployOperation ordering bodies are checked at the following sites.

| Caller | call rel32 |
| --- | --- |
| 0x4d3cf40 | 0x4d3d550 |
| 0x4ed3fb0 | 0x4ed4732 |
| 0x4fb6730 | 0x4fb6eb2 |
| 0x542f600 | 0x542fd82 |
| 0x582a4f0 | 0x582ac72 |

At 0x51c8e4e and 0x51c8e62 the remaining lengths come from +0x40.
The traversal reads a u16 at node offset 0x692 and descends through
+0x698. The 0x98 strides at 0x51c9227 and 0x51c9236 select keys.
The unsigned comparison at 0x51c924c uses key offset 0x90 first.
Six byte-string comparisons use pointer/length pairs at +8/+16 and
successive 24-byte strides. The branch at 0x51c92e8 tests AL against zero.

## Implementation and comparison

The inferred key orders the outcome index, fraction text, details,
name/description and two side names. Concrete wrappers and field names
remain inferences. Compiling element ordering, set ordering, iterator
equality and iterator ordering together exposes two cmp_by symbols.
We follow the compiler relocation from compare_sets to select one.
The direct compare_iters control gives 1,930 bytes. The prior settlement
packet had a 1,850-byte candidate. Neither is used as the source.
Two fresh builds agree on the complete selected object, code and fields.

[bodies.bin](bodies.bin) concatenates the three unmodified STT_FUNC bodies. See
[census.json](census.json) for object and body hashes, raw differences,
masks and ordered referents. For ordering, 1,858/1,914 bytes are raw equal. All 1,858
fixed bytes match. Only the 14 compiler four-byte fields with addend -4
are masked. Each decoded target displacement is then checked separately.

* Six GOTPCREL fields reach the memcmp GLOB_DAT import at 0x64dfb50.
* The same object contains the 536-byte map Iter::next matching 0x5133fb0
  outside relocations. Its raw symbol identities independently bind all
  remaining fields. Four GOTPCREL operands reference the unwrap_failed
  slot 0x64df830, relocated to 0x1680c10 with the Option panic message.
* Four PC32 operands reference 0x64a3718 (three) and 0x64a2068 (one).
  Both 24-byte Location records and the relocated 95-byte navigate.rs
  path agree, including line/column pairs 534/47 and 161/36.
* The 16 decoded CFI rows agree and the five call sites in the 32-byte
  LSDA at 0x395354 match byte for byte. [offline.log](offline.log)
  records these checks and rejections of truncation, extension, endpoint
  damage and one mutation per operand.

## Set equality

The second build configuration keeps element comparison and iterator
equality, replacing the two ordering callers with set equality and set
insertion. Following set_eq's relocation selects BTreeMap::eq. This
reproduces [0x5241290, 0x524181b), the 1,419-byte FDE where
RE-005-outcome-eq-4e0a200 reported 1,344 compiled bytes.
The direct iterator equality control measures 1,420 bytes.
The checked calls are 0x4e0a3d8 in 0x4e0a200, 0x4ef6698 in
0x4ef64c0 and 0x54324b7 in 0x5432280. The first two callers are
attributed to OutcomeDeployOperation::eq. The third is a call witness only.

The initial length comparison at +0x10 in each set precedes the tree
walk. All 1,371 bytes outside the 12 four-byte relocation fields match.
Six GOTPCREL operands use the bcmp GLOB_DAT slot at 0x64df9f8.
The same independent Iter::next check binds three unwrap_failed references
and the corresponding three PC32 locations (534/47 twice and 161/36).
Each field has addend -4. The second object also reproduces across builds,
including 16 equal target CFI rows and the three call sites in the 24-byte
LSDA at 0x39b25c. The same endpoint, extent and individual field controls
pass for equality.

## Insertion

The complete 810-byte FDE [0x51d1c60, 0x51d1f8a) has checked calls
at 0x482087a in 0x48207c0, 0x48d6891 in 0x48d6480 and 0x56938d8
in 0x56937a0. The first is a BTreeSet sequence visitor. The stride
0x98, count offset 0x692 and child offset 0x698 agree with the ordering
path. The comparison at 0x51d1cc1 calls the known settlement comparator.
These checks resolve the key-layout question left open in
RE-002-node115-sysroot-residual-census.

The probe delegates Ord to a record of the same fields so the comparison
remains out of line. At the default ThinLTO import limit the 818-byte
build has an extra cleanup path. With import-instr-limit=250 the selected
object repeats exactly and all 750 fixed bytes match. This is a build
recipe, not an inference about the original compiler command. The 15
four-byte fields have addend -4. Controls reject the default build,
truncation, extension, two opcode mutations and all 15 operand mutations.
The 16 CFI rows agree and the five call sites and all 40 LSDA bytes
at 0x3958a0 match.

* PLT32 calls to 0x4d3cb30 (381 bytes), 0x4c37410 (2,928) and the
  two drop implementations 0x51c5500 and 0x4c33cd0 (135 each) match
  complete helper FDEs outside their own relocations. The last call
  goes to the _Unwind_Resume PLT stub at 0x63f0a50.
* GOTPCREL references reach memcpy via 0x64df508 and four relative
  slots. The allocation error handler at 0x141e251, panic at 0x1680e60
  and panic_in_cleanup at 0x1680cab match compiled helper bodies outside
  their relocations. Slot 0x64df480 resolves to 0x6355830. Its assignment
  to _rjem_malloc follows the object symbol. Allocator body identity is open.
* PC32 references name the capacity assertion at 0x4585c0 and the
  node.rs location at 0x649a4b0. Both symbols are defined in codegen
  unit zero and referenced from unit two. The path and location bytes
  are compared after resolving the path relocation.

## Limits

Three dependency FDEs, 4,143 bytes, 3,979 raw equal, 3,979/3,979 fixed
and 41 relocation fields. No credit for the witnesses or lower copies.
No vtable dispatch was observed. System comparison and copy routines,
allocator implementation, recursive panic path, global layout, frame
pointer encodings and full ELF remain outside the comparison. No gate
change. Next check nested call destinations in the recursive insertion
helper against its existing evidence.
