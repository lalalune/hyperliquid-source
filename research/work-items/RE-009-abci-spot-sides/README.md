# RE-009 #3923 · ABCI root slot 2 and the two spot-book sides

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 7abdf5971d. Which Rust destructor occupies the drop slot
of the first field passed by the eight-child book visitor?

## Evidence

The [spot-book projection](../RE-009-i11359-compact-spot-books/README.md)
traces slot 2 to 288-byte book rows. At ELF VA 0x64bb350 the descriptor
pairs book drop 0x5b0baa0 with visitor 0x5968690. The visitor at +10
selects +168 and at +22 loads 0x64b6d30. That descriptor gives size
64, alignment 8, drop 0x594b050, visit 0x5106a30 and constructor
0x51069e0. The visitor jumps to 0x5869e80. Its calls at +0xdf and
+0x17b both visit a map via 0x4d9e340. This is evidence for a two-side
array. It does not prove the vtable drop is called during root reduction.

[census.json](census.json) gives raw comparisons, exclusive FDE ends,
descriptor bytes, relocation fields, selected xrefs, frames and helper
gaps. 0x594b050..0x594b1fc handles maps at +0 and +32. Each uses
2^63 in the capacity word to select the tree. Otherwise the ring
elements are destroyed and nonzero capacity releases 136 bytes per
slot. The second free at +0x131 is a tail transfer. A shared unwind
path compares the completed count to two at +0x18c. Only the first
side's failure calls the remaining map drop at +0x199.

## Comparison

The existing MIT [paired level probe](../RE-001-node115-paired-level-maps/probe.rs)
uses the repository L1Map, NonZeroI64 and a 128-byte layout model.
Its 16-unit build produced 417 bytes with a call for the second free.
Three codegen units reproduce the 428-byte post-ThinLTO STT_FUNC
twice. The [earlier upper iterator study](../RE-006-level-iter-5252e30/README.md)
uses the same tree destination in other book decoders.

| ELF VA | Role | Raw | Outside fields |
|---|---|---|---|
|0x594b050|array|393/428|388/388|
|0x5946600|remaining map|191/208|188/188|
|0x5859230|ring drop|265/297|261/261|
|0x57dfc60|ring guard|89/103|87/87|

Only the first row is new. Its ten four-byte PLT32 and GOTPCREL fields
have addend -4. The replay checks all destinations and rebuilds the
displacements. The GOT slots 0x64df4a0 and 0x64df4c0 resolve to
0x635de30 and 0x1680cab. The PLT import is _Unwind_Resume. CFI and
LSDA agree after personality binding, except four additional CFA padding
bytes in the ring object. Single-bit changes at every position in all
four bodies fail placement. Only field changes pass masking. Five
redirects from the other masked hit 0x242d670 also fail placement.
That hit is outside the lane. Two separate side fields give 419 bytes.

## Reproduce

Linux x86-64 with repository Python dependencies and locked allocator
dependencies from [row lists](../RE-009-abci-row-lists/verify.py).
Rust 1.95.0, edition 2024, PIE, opt-level 3, overflow checks on, three
codegen units, ThinLTO, LLVM inline threshold 300. The verifier selects
post-LTO objects with -Csave-temps and no final link (-Clinker=true).
Neither the probe nor captured programs run.

```sh
d=research/work-items/RE-009-abci-spot-sides
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/replayside82.log
cmp "$d/offline.log" work/replayside82.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x594b050 --stop-address=0x594b1fc artifacts/node/115/hl-node
```

Use --write to regenerate the comparison. On a baseline without this
window run `bash "$d/register.sh"`, stage the packet and run `make catalogue`.

## Limits

The tree iterator at 0x5252e30 differs here (1257 vs 1030), and the
level row at 0x57d96a0 differs (210 vs 243). Exact row fields, nested
data, full link and transitive identity remain open. Next, reproduce
both nested drops under the same array build. One rust-core dependency
under orderbook. No first-party or gate credit.
