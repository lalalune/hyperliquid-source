# RE-001 #3906 · Empty secondary vote map at 0x3304870

Foundation, vendored-crates. Linux x86-64 hl-node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only, reference bdba3ac91d. Can a zero-sized pair visitor
explain the 2179-byte MessagePack function called twice from the
[unit vote reader](../RE-001-node115-foundation-vote-pair)?

## Evidence

The E8 calls at ELF VAs 0x3342618 and 0x3342dad reach the same
.eh_frame range [0x3304870, 0x33050f3). The first is in the named
field path and the second in the positional path. The map and sequence
branches call 0x2f3a020 and 0x32f8a70 at 0x330499f and 0x33049f4.
The latter's 1662-byte body agrees outside its fields in this build.
At 0x3304e13 the byte branch calls the [129-byte copied-byte visitor](../RE-001-map-empty-key-3793bf0).
The 225 and 18 signed table entries at 0x730548 and 0x7308cc
resolve to 17 and 9 distinct instruction offsets respectively.
The indirect call at 0x3304915 uses 0x64e2e58, a RELATIVE slot
for 0x33fbad0. The corresponding object symbol names any_num.

## Model and comparison

The earlier vote probe emitted only 1372 bytes for this helper.
Its generic preallocation divides by the pair size. Here the
independent visitor asks for at most one entry or tuple. NoVoter
is an enum with no variants. There can be no successful nonempty
row, so the only success constructs a default empty L1Map. This
models the inferred empty-key case alone. The NoVoter name and
connection to a particular tracker remain inferences.

Two clean builds retain the visitor in both a library and its
consumer. Removing the library use changes the consumer's +0xa5
from FF 15 to E8. The any_num relocation changes from GOTPCREL
at +0xa7 to PLT32 at +0xa6 and the extent falls to 2178 bytes.
The library's own 2058-byte specialization is also a miss.
Separate roots in vote.rs preserve compilation context only.

One complete post-ThinLTO consumer STT_FUNC qualifies. 2028/2179
bytes agree raw and 2023/2023 outside 39 four-byte PC32, PLT32 and
GOTPCREL fields. Addends are -4 except +896 for the second table.
The replay checks symbol consistency, both table bases and each
arm, the EOF descriptor and string, panic Location line and column,
FDE extent, CFI tail and all 64 LSDA bytes. It reapplies observed
bindings, so the placement check depends on target displacements.
An opcode change, shift, truncation, omitted field or changed arm
fails. A low-bit mutation at every placed byte fails exact equality
and survives masking only inside the 39 fields. See census.json,
bodies.bin and offline.log for offsets, hashes, unplaced bytes,
bindings, unwind and both runs.

## Reproduce

Linux x86-64 repository root, Python 3.12, pyelftools 0.33, Capstone 5,
Cargo and rustc 1.95.0. Fresh offline locked builds using the existing
serde 1.0.229, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0 dependencies.
Release, ThinLTO, overflow checks, v0 symbols, 16 consumer codegen
units. No captured or built binary runs.

~~~sh
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-empty-vote-rows
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" work/deps75$i work/emp83$i
done
bash "$p/build.sh" work/deps75a work/emp83c control
python3 -B "$p/rebuild.py" work/emp83{a,b,c} >work/empty83.log
cmp "$p/offline.log" work/empty83.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial capture appends --write to rebuild.py, then census.py
--register and make catalogue.

## Remaining gaps

Nine of fourteen distinct local helper targets qualify. This probe
misses 0x33fbad0 (718/715), 0x2f3a020 (455/484), 0x3793bf0
(122/129), 0x30273d0 (56/56) and 0x3010b10 (203/203).
No helper or existing visitor receives extra credit. This is a
separate compilation from the parent. Full paths, CIE, personality,
vtable, recursive binding and linked identity remain open. No gate
change. Next distinguish the error layouts at 0x3010b10.
