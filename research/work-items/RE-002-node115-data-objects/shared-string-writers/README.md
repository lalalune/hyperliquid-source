# RE-002 #11363 Which String writer tables share write_fmt?

Foundation / Rust alloc and core, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4e20a0272077ad05b469bd6634125b07b5a4ff0d.

## Evidence

Change types: non-ui
Test results: Two independent builds reproduced 44 candidate tables, 12 distinct write_fmt destinations and 144 distinct complete method FDEs (17,784 bytes with GOT placements). Six tables already have relocation comparisons in chrono-writer-relocations. The other 38 add 152 raw RELATIVE records.
Runtime logs: records.json contains compiler relocation dumps, input and object hashes, full placed code by ELF VA, FDE extents, reserve edges, table groups and window hashes. linked.hex is the concatenation of the new linked relocation windows in offset order.
Proof of change: At 0x63f8548 the first three entries select 0x14a8890, 0x149e9b0 and 0x149e8a0. The fourth selects 0x150bab0. Its LEA at 0x150bab6 loads 0x63fc0b0, a different table with the same write_fmt and reserve destination. Each of 32 such sharing cases rejects the single-table code model.

## Reproduce

From the repository root with the same release tikv_jemallocator dependency directory as chrono-writer-relocations, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0 and its rust-lld 22.1.2, run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/shared-string-writers
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps > work/peer.json
cmp work/peer.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only offline compilation, linking and static reads. The sibling glue.rs and compile_object provide the ThinLTO coercion and exact build options. The two compiler objects contain distinct local String methods and a shared Rust symbol, defined by one and imported by the other. Upstream allocator terms apply.

## Implementation and comparison

Scan every eight-byte aligned .data.rel.ro position with room for 48 bytes. Require RELATIVE slots at offsets 0, 24, 32 and 40 with complete .text FDE sizes 21, 108, 270 and 19. This defines the denominator. The slot destinations are placement hypotheses. Resolve the last method's table reference and both append methods' growth calls. Require a self-referencing destination table with identical write_fmt and growth helper. Link the two codegen units at those positions using rust-lld -shared -Bsymbolic. The script retains both compiler tables and their methods, excluding unrelated sections. Re-evaluate the three external GOT displacements per writer as in the sibling packet. Compare all instructions and both complete tables. No masking of .rela.dyn. Both endpoint flips per new range fail equality.

The control links only the defining object at each secondary table. All four relocation records still agree in each case, while the resulting write_fmt references the secondary table and fails full-body equality. The paired build resolves this discrepancy in all 32 cases.

## Results and limitations

Propose only the 38 disjoint windows in records.json, 3,648 raw bytes absent from the base data catalogue. No additional method or table credit. The matching graph supports this Rust instantiation without proving unique source identity or actual build partitioning. Other FDE sizes, reserve implementations, whole-link placement and all gates remain open. Next compare the two 127-byte growth paths against the more common 142-byte specialization and their allocator references.
