# RE-009 #3923 · Slot 31 context and mempool cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b0ba849db4, inventory checked against 16a103c42a.
What does cleanup of the two block contexts do when the pool is a tree?
This is a dependency of the ABCI root receiver. The
[EVM pool path](../RE-001-node115-evm-pool-replace/paths.tsv) supplies
the allocation to EVM, rust-alloc. No first-party or gate credit.

## Observations

All addresses are ELF VAs. [census.json](census.json) records the
exact call operands, FDEs, frames, raw differences and object symbols.
At 0x5442716 the root builder references 0x64a8520, the 9944-byte
receiver with destructor 0x5635bb0. Its visitor 0x566ff20 uses the
944-byte descriptor at 0x64ab778 for two fields. The destructor
calls 0x5638a00 at 0x5635bf5 and 0x5635c01, with two more calls on
cleanup paths. At 0x5638a0a subtracting the word at +0x378 from
zero overflows only for 0x8000000000000000. That path calls 0x524b5d0
with the address of +0x380. The other calls 0x585e1b0. There is
also a direct call at 0x4801a1d in 0x48017b0.

0x524b5d0 builds an owning tree iterator. A null root gives it an
empty range. It calls 0x51dcf80 for the next entry and stops on
a null result. The value vector is at node +8 + 24 times the entry
index. Starting at row +16 it calls 0x5b11010 at 352-byte intervals.
An empty vector skips the row loop. A nonzero capacity releases
capacity times 352 bytes. The unwind path continues at the next row,
frees the vector and calls 0x51bfb90 at 0x524b72b to drain the rest
of the tree before resuming unwinding.

## Inference and implementation

[pool.rs](pool.rs) instantiates BTreeMap with a 20-byte key and a
vector of pairs. The [reader](../RE-011-alt-evm-decoders/harness/l/src/node.rs)
suggests address, time and signed transaction. The comparison fixes
stride and drop offset. It cannot identify the 16-byte prefix, prove
the key type or establish the contents of the 336-byte payload.
The payload destructor is an opaque call boundary.

| Full FDE, exclusive end | Raw equal | Outside fields | Fields | Scope |
|---|---:|---:|---:|---|
| 0x524b5d0..0x524b744 | 334/372 | 332/332 | 10 | New EVM dependency |
| 0x51bfb90..0x51bfca4 | 248/276 | 244/244 | 8 | Existing guard, control only |

Both builds agree. Every field is a four-byte PLT32 or GOTPCREL
relocation with addend -4. Each source symbol has a single binding
across both functions. With the observed destinations both bodies
are byte equal. The frame and LSDA comparisons agree after binding
the Rust personality to 0x5cad7b0. Flipping a bit at every byte
separately survives masking only within fields. All flips and swapping
the iterator and payload call targets fail placement. Widening the
payload by eight bytes or reversing the pair still emits 372 bytes
but both fail comparison. The complete same-length FDE search also
finds the map at 0x247ed90 and the guard at 0x2435500 and 0x38f5400.
None is registered here. The [existing guard](../RE-002-i3929-rust-core-drop-layouts/README.md)
retains its original window.

This build's 938-byte dying_next differs from 0x51dcf80. The six-byte
payload wrapper does not reproduce the 748-byte transaction drop.
Their existing independent windows do not establish transitive
identity here. The other context branch, runtime behavior, data and
final ELF layout remain open. Next compare node traversal order in
the two 938-byte bodies.

## Reproduce

From repository root on Linux x86-64 with repository Python dependencies
and the offline Cargo cache. The verifier uses the locked allocator
build from RE-009-abci-row-lists and rustc 1.95.0 with edition 2024,
opt-level 3, overflow checks, PIE, eight codegen units, ThinLTO and
inline threshold 275. Only post-LTO objects are read. The linker is
disabled. Neither probe nor captured binaries run. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-pool-tree
rustfmt +1.95.0 --edition 2024 --check "$d/pool.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/tree-replay88.log
cmp "$d/offline.log" work/tree-replay88.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_register_census_delta tests.test_abci_vtable_census_115
objdump -d -Mintel --start-address=0x524b5d0 --stop-address=0x524b744 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51bfb90 --stop-address=0x51bfca4 artifacts/node/115/hl-node
```

Use --write to regenerate the saved records. 0x524b5d0 has since been registered as `node115-i11390-p03-524b5d0`. This packet adds no window and is kept
because the slot 32 comparison in RE-009-abci-vtg-drop uses its comparator.
