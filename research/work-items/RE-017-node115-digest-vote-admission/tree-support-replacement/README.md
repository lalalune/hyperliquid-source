# RE-009 #3923 · Tree support replacement during ABCI digest admission

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 52d2180a6c632b68d97bf96e96a4084fc8200365. Component abci.
Follow-up to flat-support-replacement at cb78b78d461242f255b3a1371fed670538953dae.
That packet binds the callers at 0x28b410e and 0x28b415d, the common
per-family exchange tails and the result tags. It left the tree route open.

## Evidence

Change types: non-ui
Test results: From repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/tree-support-replacement/check.sh`.
This uses the sibling packet's static decoder utilities and rustc driver.
The log includes versions, both locked offline Cargo profiles and Clippy.
Runtime logs: offline.log includes the bounded disassembly with bytes, FDEs,
relocation and differential results with checkout prefix removed. Static
target data only. Only independent Rust runs in the comparison.
Proof of change: support.rs previously required a flat hit. The new
replace_tree_hit resolves a matching value from the tree root, with 1,826
successful full-image comparisons and seven rejected evidence mutations.

## Observations and inference

ELF VA 0x2dc0b92..0x2dc0cdb and 0x2dc1162..0x2dc128b load root and
remaining height from map +8 and +16. Both resolve memcmp through the
GLOB_DAT at 0x64dfb50. The incoming key is first, so a positive sign
advances the scan. Equality jumps directly to subtraction of r15 from
the node pointer, even before leaf depth. A negative sign takes the
current edge and exhaustion takes edge count. Height subtraction underflow
instead exits to vacant processing. Child pointers have stride eight.

| Key width | Key base | u16 count | Edge base | r15 seed | Value base |
|---|---|---|---|---|---|
|20|0x320|0x3fe|0x400|64|8|
|32|0|0x482|0x488|-288|0x168|

Each comparison reduces r15 by 72 before testing equality. Therefore
value i begins at 72 times (i+1) minus the seed. Eleven slots fit the
observed regions. The same vector and qword copies displace 72 bytes
and replace them in place. No semantic interpretation of padding is needed.

## Validation and limits

The checker decodes offsets and strides and passes them to compare.rs.
Synthetic subtrees with 1 through 11 root keys and 11 entries per child
exercise every root and leaf hit. Keys differ late, including unsigned
bytes above 127. Expected images come from construction positions,
independent of search. Mutations cover count, seed, stride, equality,
child offset, comparison width and import displacement. Rust tests cover
misses and invalid lengths, pointers and height. Checked failures and
synthetic address resolution are adapter choices. Valid ordering and
a consistent tree are preconditions. No demotion policy, missing-key
insertion, native allocator, signature validation or tracker integration
is claimed. No compiled window, masks or full gate requested. Next trace
the tree-to-flat conversion below 32 entries before support lookup.
