# RE-005 #3912 · VoteGlobalAction N field representation

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6cd3e447ba. How are the s and j fields passed to serde in
three tagged serializers?

## Observed in the target

ELF VAs. The dispatchers load Action, VoteGlobal, type and VoteGlobalAction.
The payload blocks load N, push two and one and call the struct variant
writer. The first field call passes s and a single word loaded at +8.
After a result check the next call passes j and a word at +16. census.json
preserves all six sites, their surrounding bytes and enclosing FDE bounds.

| Writer | Dispatch site | Payload | N load | Variant target | s site | j site | Field target |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pretty JSON | 0x36b0549 | 0x46bd4e0 | 0x46be7f8 | 0x471d200 | 0x46be85f | 0x46be87d | 0x4679970 |
| Named MessagePack | 0x36b2ddf | 0x46c3d40 | 0x46c5730 | 0x471cf80 | 0x46c57c0 | 0x46c57e2 | 0x467a9a0 |
| Owned MessagePack | 0x36b575f | 0x46bae40 | 0x46bc830 | 0x471d460 | 0x46bc8c0 | 0x46bc8e2 | 0x467a9a0 |

FDE 0x12b6128 covers [0x4679970, 0x4679a5a). FDE 0x12b648c
covers [0x467a9a0, 0x467aaaa). Count the shared MessagePack body once.
The profile labels follow the dispatcher and struct variant traces in
the VoteGlobal S and CSigner packets.

* JSON +23 moves rdx to rsi. MessagePack +28 moves rcx to rsi.
  Both call 0x466fd10. Its +7 test examines all 64 bits. Zero branches
  to +160 and sets tag 14. Nonzero sets tag 4 and stores the whole word
  at +8. The two successive boxes have tag 19 with the 11-byte name
  Unvalidated, then tag 15.
* The writers check tag 28 at +31 and +36 respectively. The error paths
  return one word or copy 24 bytes. Success pairs the single-byte key
  with the buffered value. At +111 and +129 a length unequal to capacity
  skips growth. Otherwise a call through 0x64e5f98 reaches 0x43bc0c0.
  The index is multiplied by five then shifted four bits for an 80-byte
  stride. Cleanup calls 0x46ecd10. No vtable dispatch in these extents.

## Inference and comparison

The observed encoding agrees with Option of Unvalidated of NonZeroU64
for each field. RE-010-node115-gas-auction-change already registered
0x466fd10. Here both builds reproduce that 251-byte helper outside its
ten relocation operands, including the zero branch, and its 37-byte LSDA.
The new evidence connects it to both keys in these three callers.
No additional helper credit.

The N arm of src/node115-alt-trading-action-serialize/src/vote_global.rs
uses optional Unvalidated of u32. Compiling that field type in the same
JSON probe gives 235 bytes, with two separate 32-bit moves at +23.
Its 250-byte helper compares esi to one and stores tag 3 and edx at +4.
This fails both the branch and payload width checks. The shared crates
are unchanged. The serialization observation alone cannot establish
accepted parser inputs or the original source type spelling.

driver.rs isolates these fields with the repository's Unvalidated type.
A second tuple variant induces reuse of the option serializer. It makes
no claim about a node variant. build.sh outlines field, end, unit and
struct variant methods in a temporary serde 1.0.229 copy and adds a
shared field vector push. The existing locked harness supplies dependencies.
Rust 1.95.0, opt-level 3, ThinLTO, checked overflow and one driver codegen
unit give identical selected object text and census across two builds.

| Body | Raw equal | Equal outside RELA | LSDA equal |
| --- | --- | --- | --- |
| JSON | 215/234 | 214/214 | 29/29 |
| MessagePack | 247/266 | 246/246 | 33/33 |

Each mask covers five four-byte PLT32 or GOTPCREL operands with addend
-4. Linked text passes under the same masks. The reader verifies target
destinations, relative slots and the unwind PLT binding. A bit flip
at every byte fails off-mask or changes a resolved operand within the
mask. Short and extended bodies fail. CIE and FDE bytes agree except
for the personality displacement, CIE distance, PC and LSDA displacement.

## Limits

The panic-in-cleanup helper matches outside relocations. Growth measures
100 bytes in the node and 88 in this build. Content drop differs at 30
offsets outside RELA in 1,005 bytes. Nested helper bindings, personality,
caller equivalence and original link layout remain open. No first-party
or gate credit. Next check the deserializer's zero and range handling
independently before changing the shared model.

## Reproduce

From the repository root with cached dependencies. Static only. Tool
versions and lock digest are in offline.log, recorded with the same
files staged at work/lane28/npacket. Use two fresh output directories.
The ELF reader is shared with RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-vote-global-n
bash "$d/build.sh" work/lane28/na
bash "$d/build.sh" work/lane28/nb
python3 -B "$d/census.py" --builds work/lane28/na work/lane28/nb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the paired replay to regenerate bodies.bin and census.json.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
