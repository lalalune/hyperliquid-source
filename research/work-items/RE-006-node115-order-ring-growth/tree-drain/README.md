# RE-006 #3915 — when does a level return to flat storage?

Orderbook on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base aad51282a625d2edff08b252d94d7e49067d41d2. Independent Rust in
src/node115-order-ring-growth/prune.rs with the existing locked crate.

## Reproduce

Run `bash research/work-items/RE-006-node115-order-ring-growth/tree-drain/run.sh`
at repository root with Python assertions enabled. See offline.log for
versions, input hashes, full FDE hashes, selected disassembly, offline
Rust checks and negative results. Checkout prefix removed. Only local
Rust was executed. The sibling tree-remove, flat-drain and flat-search
run.sh replays also passed with this change.

## Evidence

The previous drain required a flat map. Levels::drain now follows the
tree arm of the same ready-row call at ELF VA 0x518e9c8. The initial
tree removal (tree-remove packet) returns tag and payload. At 0x4de02fb
the post-attempt length is loaded before any tag test. Above 31 skips
conversion. Otherwise the root is taken and the two iterator ends and
length prepared. 0x4de040e calls 0x5ba3a60. The result becomes capacity,
pointer, zero head and length at 0x4de04a6. A miss therefore converts
a short tree but skips prefix deletion via 0x518e9d1.

After a hit, 0x518e9e0 checks the tree sentinel and length below 32.
The second conversion site 0x518ea6b calls the same collector. On a
remaining tree the zero edge at +0x118 leads to the first leaf. The
comparison at 0x518eb64 joins the flat tie comparison at 0x518ebc1.
A greater front exits. Otherwise the tree handle with index zero reaches
0x4da888b, calling the same removal helper as ordinary deletion. Length
drops and the caller jumps back to the size check at 0x518ebd7.

The collector allocates length times 24, with empty pointer 8. It calls
0x51da3a0, reading keys from 16-byte slots and values from +0xb8+8*i.
The iterator descends edge zero, advances indices and ascends using
+0xb0 and +0x110. This supports consuming a sorted BTreeMap into a Vec
then a VecDeque. The Rust enum models logical variants only.

## Implementation and comparison

Two optimized objects were identical. Collector 647 vs 641 bytes and
iterator 957 vs 938 bytes are full extent mismatches. No masks or aligned
credit. The allocator, unwind behavior, iterator cleanup and complete
caller identity remain open. No vtable inference or captured execution.

## Results and limitations

14 tests passed, including two wrapped ready rows crossing to flat and
stopping at an unready row. The independent sorted-vector oracle uses
the suffix after an exact hit, or the entire input on a miss. Across
378432 cases it verifies payloads, order, representation and flat
capacity with unsigned extremes, all lengths 0 through 72 and all
circular selections. 130176 short misses distinguish hit-only conversion,
92160 late crossings distinguish a single size check, and 5760 final
lengths of 32 distinguish a non-strict threshold. Three one-bit immediate
mutations change the decoded bounds or stride. Synthetic short trees
test branch behavior without asserting reachability from insertion.
No gate requested. Next trace insertion and the opposite transition.
