# RE-009 #3923 · Tracker destruction in ABCI state and root jobs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f56194. Can one Rust layout explain both tracker slots, including
the drop, visitor and constructor entries in their root descriptors?

## Evidence

The [root projection](../RE-009-node115-hash-signature-tracker-root/README.md)
binds slots 56 and 57 to adjacent 184-byte receivers. The
[MessagePack result](../RE-009-i3923-state-rmp-result/README.md) follows
decoded state into 0x4854da0. [census.json](census.json) records
ELF VAs, exclusive FDE ends, incoming LEA/call pairs, instruction bytes,
field relocations, helper checks, frames and descriptor data.

| Drop FDE | State offset | History | Vector cleanup | Time cleanup | Raw / 383 |
|---|---|---|---|---|---|
|0x484f530..0x484f6af|+0x2278|0x486d370|0x4858b00|0x48517a0|341|
|0x4854c20..0x4854d9f|+0x2330|0x486ed80|0x485dfd0|0x48517a0|339|
|0x56216f0..0x562186f|+0x2278|0x562cc30|0x5626ce0|0x5622960|349|
|0x5624f10..0x562508f|+0x2330|0x562da90|0x5629a60|0x5622960|347|

0x4854da0 and 0x5634bf0 each call their pair twice at these RBP
displacements. 0x563e6b0 and 0x5642360 call the latter pair at
+0x4908/+0x49c0 and +0x3d98/+0x3e50 respectively. The lower pair's
relationship to the upper pair is inferred from these sites, layouts
and independently bound operands.

All four drop the prefix at +0. They walk the vector at +72, calling
0x5b0d830 at element +8 in steps of 104. Empty vectors skip the
loop. Nonzero capacity releases capacity times 104 bytes. At +96
zero capacity needs no free, a nonempty allocation releases capacity
times 24 and the high-bit-only sentinel selects the tree walk through
0x51dc470. Landing pads handle prefix failure, release remaining
quorum rows on element failure and drop times before resuming unwind.

## Implementation and comparison

[tracker.rs](tracker.rs) models the map enum with Result, BTreeMap and
VecDeque. Private ManuallyDrop fields with non-inlined destructors
isolate the two observed call boundaries. Exposing time iterator next
and limiting loop rotation kept one dying_next call. Earlier single-unit
probes emitted 415 bytes with a repeated call or a 383-byte ring-first
variant that failed at +0x69. Original types and compiler flags are unknown.

Two builds give one 383-byte STT_FUNC. Exactly four same-length #115
FDEs qualify. Each has twelve four-byte RELA operands with addend -4
(PLT32 calls and GOTPCREL indirect transfers). Together 1,376/1,532
bytes agree raw and 1,340/1,340 outside those fields. Binding to
observed destinations reproduces each body, including three free
sites through 0x64df4a0, cleanup panics through 0x64df4c0 and
_Unwind_Resume PLT. CFA and LSDA match with the Rust personality
bound to 0x5cad7b0. One-bit changes at every position fail placement.
Only field changes pass masking. Swapping sibling history or vector
cleanup targets also passes masking and fails placement. A 112-byte
quorum stride and moving times to +104 both give 383-byte negatives.

The same build emits a five-word trait object descriptor. The builder
at 0x54423c0 references 0x64a87f0 and 0x64a8818. Each agrees on
unrelocated bytes, size 184, alignment 8 and pointer slots 0/24/32.
All three pointers bind to matching functions. The
[visitors](../RE-002-node115-elf-root-visitors/README.md) at
0x5ad0690 and 0x5ad07c0 each match 281/303 raw. The shared
[constructor](../RE-002-node115-elf-root-constructors/README.md)
at 0x5ad0630 matches 87/93. All three match after placement and
unwind comparison. Visitor PC32 fields reference six child descriptors
with matching size, alignment and pointer occupancy. The PLT32 call
reaches 0x4e1ab10. Constructor GOTPCREL fields reach 0x64df480
and 0x64df498. Existing method windows receive no new credit.

## Limits

The 172-byte vector and 171-byte time cleanup functions qualify
with their own call targets checked. History differs (263 vs 333),
as do vote cleanup (158 vs 362), dying_next (681 vs 938) and the
group helper (11 vs 900). Child methods use external boundaries.
Each comparison has its own placement. Global symbol placement,
transitive data and helper equivalence, and runtime behavior remain
open. Only the four new rust-core dependencies are registered under
ABCI. No gate change. Next, reproduce the history and vote drops in
the same build.

## Reproduce

From the repository root on Linux x86-64 with repository Python
dependencies and the locked offline allocator build used by
[the row lists](../RE-009-abci-row-lists/verify.py). Rust 1.95.0,
edition 2024, opt-level 3, overflow checks, PIE, eight codegen units,
ThinLTO, inline threshold 225 and rotation-max-header-size 0.
The verifier reads post-LTO objects. The unused probe link allows
unresolved external calls. Neither linked probe nor captured code runs.

```sh
d=research/work-items/RE-009-abci-tracker-drop
rustfmt +1.95.0 --edition 2024 --check "$d/tracker.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/replay82.log
cmp "$d/offline.log" work/replay82.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_register_census_delta tests.test_state_rmp_result_115 tests.test_abci_vtable_census_115
objdump -d -Mintel --start-address=0x56216f0 --stop-address=0x562186f artifacts/node/115/hl-node
```

Use --write to regenerate the comparison. On a baseline without these
windows run `bash "$d/register.sh"`, stage the packet and run `make catalogue`.
