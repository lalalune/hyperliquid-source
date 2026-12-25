# RE-002 #11388 · Fee history table bundle construction

EVM RPC / storage, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 89df23d4ac8895ac5c4833c5959f2e13c7e24b18. MIT.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0, cargo, GNU C build tools and the vendored
sources in tree. Only the probe is built. Neither ELF is executed.

```sh
p=research/work-items/RE-002-i11388-fee-history-drop-inlining/table-bundle-clone
python3 "$p/replay.py" >work/clone-check
cmp work/clone-check "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling typed-extension-transfer treated the constructor
as opaque. At ELF VA 0x2a06544 the lookup supplies rsp+144 as destination
and calls 0x232ae70 before probing. The log includes its complete 507-byte
FDE body and unlinked Rust section. Three 40-byte records have lengths
at +16, +56 and +96. Each positive length feeds allocation and memcpy,
with capacity set to length. Zero length yields pointer 1. Both paths
increment the shared count through the pointer at record +24 with lock
inc and branch on signed flags. A byte at record +32 is retained.
The third record is written directly while the first two are staged.

## Implementation and comparison

bundle.rs independently models the three records with Vec, Arc and a
byte. The type interpretation uses the RE-008-node115-three-table-drop
layout hypothesis. Its existing locked harness supplies the upstream
placeholder store and tikv-jemallocator. Replay replaces only the temporary
copy of src/lib.rs. ThinLTO, opt-level 3, overflow checks, eight codegen
units, -Csave-temps, offline locked Linux release. Two primary compilations
around a Vec<u16> control compare section bytes, relocation tuples and
exception bytes. The explicit length invariant is valid for Vec<u8> and
needed locally for code generation. A derived clone produced 541 bytes,
and stating all three bounds at function entry produced 517.

## Results and limitations

393/507 bytes raw agreement. All 13 four-byte relocation operands are
checked by kind, symbol family, addend and decoded destination, including
relative GOT addends and the memcpy import. Helper implementations remain
outside this comparison. 393/455 literal bytes match. All 62 differences
are in the 64 bytes [0x232afbd,0x232affd). The two instruction orders
produce the same 104 output bytes by symbolic origin, assuming disjoint
stack and output. Scratch registers, intermediate store visibility and
padding values are outside this claim. No additional normalization.
The log retains both schedules. Controls flip one bit at each of 443
other positions and four store-block displacements, omit each relocation
and vary element width. No registration or full gate requested. Exact
scheduling, concrete payload types and surrounding poll remain open.
See sibling table-unwind-order for the new exception comparison. The
existing RE-009-node115-archive-index-clone already matches all 455
literal bytes. This alternative probe supplies independent exception
metadata and earns no additional code credit.
