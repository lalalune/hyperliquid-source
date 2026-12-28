# RE-012 #3927 · Borrowed exclusion set at 0x5347470

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d6aa309b71ba675d7fd6d20428fe30184652777e`.
The [peer IP builder](../RE-012-i3927-computed-ips-placement/README.md)
exposed a direct call at 0x5b2af21 to an unregistered 994-byte FDE.
This packet registers that one [rust-alloc dependency](../../byte-windows/node-runtime-exclusion-collect.json).
The caller inventory stays at 872 compared out of 901.

## Observed behavior

The caller lends a 72-byte iterator over the set at payload +180.
The helper reads its count at +40 hex, checks the product with 20,
allocates space for exactly that many addresses and traverses the tree
in order. It skips sorting for zero or one address, calls 0x53e5830
for 2 through 20, and uses slot 0x64e4df8 for 0x4f3cef0 above 20.
Nonempty inputs reach 0x4ca9730 for the bulk tree build. The result
occupies 24 bytes. The input nodes remain unchanged in the replay.

## Reconstruction

The MIT [Rust harness](../RE-002-node115-address-set-collects/harness/src/lib.rs)
already has a `set.iter().copied().collect()` candidate. Its earlier
[negative result](../RE-002-node115-address-set-collects/README.md)
identifies two extra insertion sort arguments. The eight-unit build with
c0 through c8 reproduces 1,004 bytes. [compiler.py](compiler.py) imports
the sort definition from the same ThinLTO build, checks that all 13 calls
pass offset one and changes its linkage to internal. LLVM interprocedural
constant propagation and dead argument elimination remove that offset
and the unused comparator parameter. No target code enters the build.

The resulting collector has 939 equal byte positions before placement.
All 938 bytes outside its 14 four-byte fields agree. The [verifier](verify.py)
checks the complete CFI program and exception table under the harness
parser, which strips trailing zero padding from CFI. It checks each
binding, including both navigate.rs locations at lines 534 and 161,
and places the signed displacements. All [994 bytes](placed.bin) agree.
The original and specialized objects are recorded as extracted function
bytes with their fields and unwind data in [records.json](records.json).

The locally optimized insertion sort is 228 bytes, a mismatch. A separate
four-unit build using w0 through w2 reproduces the 209-byte #115 helper
with its memcmp reference and unwind program. The helper already had a
registration. Neither its bytes nor those of the bulk builder and drift
sort are credited here. This comparison uses #115 addresses and does
not establish independent linking, the original type names, compiler
configuration, complete cleanup behavior or whole-node equivalence.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include the bases, versions, commands and repository verification failure.
- Proof of change: run `python3 -B research/work-items/RE-012-i3927-exclusion-collect/verify.py`. A second clean build reproduced the records. The [tests](../../../tests/test_node_runtime_exclusion_collect_115.py) also reject a changed sort cutoff, symbols, locations, addends, code and unwind data.
- Runtime logs: [Paired traces](records.json) compare the target with a model placed at 0x8000000. The static interpreter uses the previous IP fixtures' allocator and external primitive boundaries. Lengths 0 through 23 with low and high address bytes give 48 returns. Five cases stop at overflow, missing front, early exhaustion and two allocation errors. Both sides visit 179 of 234 collector instructions. No captured executable or harness was run.

The [direct-call recount](../RE-012-node115-node-runtime-call-target-closure/exclusion-collect.log)
and [relocation audit](../RE-012-i3927-relocation-audit/exclusion-collect.log)
track different populations. The former leaves two targets and the latter
leaves three functions and three data references without comparisons.
