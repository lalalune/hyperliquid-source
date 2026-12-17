# RE-009: #115 tracker map traversal, ring and tree arms (root slots 32, 56, 57)

- Component ID: abci (issue #3923), task RE-009. Question: in which order do the map visitors under the slot 32 `vtg` tracker and the slot 56/57 hash-signature trackers hand map entries to their collector, and how do they read the map's physical layout? `RE-009-node115-hash-signature-tracker-root` took that order as an input and left "the choice between tree and ring traversal and the per-container order" open.
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: `f1ccb1fab467b1d4d3291111fc3398509a4d97b5` (origin/main when the packet was made).
- Claim status: observations re-derived by `verify.py` from the ELF: FDE extents and body digests of nine visitors, one shared dispatch template (43 normalized instructions) and one shared element-loop template (22), per-visitor element stride, value offset, tree-iterator target and single collector-runner call. Inferences: the meaning of the four map words (ring capacity/buffer/head/count versus tree tag/root/height/count) and that the tree arm is a standard B-tree iterator. Unresolved: the internal order of the six tree iterators. The binary was not executed.
- Scope included: the container dispatch and the element loop of the nine visitors below, an exact 64-bit replay of the ring arm, a host-boundary model and a Rust helper with tests. Scope excluded: the tree iterator bodies, the key and value visitors (mapped in `RE-009-node115-hash-signature-tracker-root`; the slot 32 record value is not mapped), insertion and update rules that decide which arm a map uses, captured state. No gate or progress change.

| Visitor | FDE end | Stride | Value offset | Tree iterator | Field |
|---|---|---|---|---|---|
| `0x4da1ba0` | `0x4da1f56` | `0x110` | `0x0` | `0x5137e70` | slot 32 `vtg` `+0x18` records (zero-sized key) |
| `0x4da0520` | `0x4da08d7` | `0x50` | `0x8` | `0x51362c0` | slot 56 inner tracker `+0x18` heights |
| `0x4d9eea0` | `0x4d9f257` | `0x50` | `0x8` | `0x51362c0` | slot 57 inner tracker `+0x18` heights |
| `0x4d9f620` | `0x4d9f9d7` | `0x60` | `0x20` | `0x513cef0` | slot 56 height record `+0x00` votes |
| `0x4d9f9e0` | `0x4d9fd97` | `0x60` | `0x20` | `0x513cef0` | slot 57 height record `+0x00` votes |
| `0x4d9dbc0` | `0x4d9df77` | `0x68` | `0x20` | `0x51373b0` | signature set `+0x00` keyed |
| `0x4da35e0` | `0x4da3997` | `0x60` | `0x18` | `0x513b200` | signature set `+0x20`; qrs element `+0x28` |
| `0x4da0160` | `0x4da0517` | `0x60` | `0x18` | `0x513b200` | qrs element `+0x08` |
| `0x4da2320` | `0x4da26d7` | `0x18` | `0x8` | `0x5136b10` | slots 56/57 tracker `+0x60` htm |

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0:

```
python3 -B research/work-items/RE-009-node115-tracker-map-traversal/verify.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test tracker_map_traversal
```

`verify.py` imports only `tools/elf_index.py`, `tools/fde_extents.py`, Capstone and `reference.py`. It rebuilds `records.json` and `oracle.tsv` and compares them with the committed files (`--write` regenerates them). `offline-log.txt` holds the outputs.

## Evidence

**Map words.** Each visitor reads the count from `[map + 0x18]` and word 0 from `[map]`, and builds the tag `0x8000000000000000` as `movabs r15, 0x7ffffffffffffff8; add r15, 8` (for `0x4da1ba0`: `0x4da1bb1`, `0x4da1bb5`, `0x4da1bf2`, `0x4da1bf5`). `cmp rbx, r15` (`0x4da1c54`) selects the arm.

**Tree arm** (word 0 equals the tag). It loads the root from `[map + 8]` and the height from `[map + 0x10]`, sets the iterator state to `root != 0` and the remaining count to the count word only for a non-null root (`setne dl; cmove r8, rcx`). Every later element comes from a direct call to the visitor's tree iterator with the state at `rsp + 0x40`. The nine state words `rsp + 0x40..0x88` are the state flag, zero, root, height, the flag again, zero, root, height and the remaining count (`0x4da1d10`..`0x4da1d3c`). That is the shape of a standard B-tree range iterator with front and back handles, but this layout, and hence ascending key order, is an inference that is not re-derived here.

**Ring arm** (any other word 0, the capacity). A zero count leaves both spans empty without reading the head. Otherwise the head `[map + 0x10]` is reduced by the capacity once (`cmp rcx, rbx; cmovae rax, rbx; sub rcx, rax`). If the count exceeds `capacity - first` (`sub rdx, rax; ja`, unsigned), the spans are `[first, capacity)` and `[0, count - (capacity - first))`; otherwise `[first, first + count)` and an empty second span. The three indices are scaled by the stride and added to the buffer `[map + 8]` (`imul` by `0x68`/`0x110`, or `lea`-based forms for `0x18`, `0x50`, `0x60`; `verify.py` computes the multiplier). The same nine stores then write state 2, the first span, the buffer and the second span's end, followed by zero, the first span's end, the buffer and the count.

**Loop.** State 2 takes the slice path (`0x4da1d82` in `0x4da1ba0`). The cursor advances by the stride until it equals the first span's end, then the second span is moved into the first and iteration continues. The key pointer is the element, the value pointer is the element plus the value offset (`lea rbp, [r13 + off]`, or `mov rbp, r13` for the zero-sized `vtg` key). Keys and values are then passed to runner `0x4e1bea0` with the count, as described in the earlier packet.

**Shared template.** After branch targets are replaced by window labels, the scaling block is collapsed and the state register (`rdi` or `rsi`) is renamed, all nine dispatch windows and loop windows are identical. The qrs vector visitor `0x5ab9e60` does not reduce to the template (control).

**Replay.** `reference.native_indices` replays the dispatch with 64-bit wrapping and reads each span until the cursor equals its end. For every layout with capacity 0..7, heads 0..2·capacity+2 and near 2^64, and counts 0..capacity+2, it equals the host model `visit_indices` where the model accepts (403 layouts). Every layout the model rejects (302) makes the native loop read outside the backing or repeat a slot. Accepted: a zero count with any head, or a count at most the capacity with a head at most 2·capacity. A head of exactly 2·capacity reads from slot 0, as the native code does.

## Implementation and comparison

- `src/node115-abci/src/abci_hash/signature_tracker.rs`: `NATIVE_MAP_TREE_TAG`, `NativeMap` (ring slots with head and count, or tree entries in iterator order) with `visit_order`, and `ring_visit_indices`. `SignatureTrackerRootInput` is unchanged; callers linearize each map with `visit_order`.
- `src/node115-abci/tests/tracker_map_traversal.rs` checks `ring_visit_indices` against all 242 `oracle.tsv` rows (capacity 0..4, including rejections). It feeds a wrapped four-slot height ring (head 3, count 3) through `reduce_signature_tracker`. Controls: the physical slot order gives a different root; a changed unused slot does not; head 7 reads like head 3 (one reduction); head 11 and count 5 are rejected.

## Results and limitations

- `verify.py`: 9 visitors, both templates shared, strides `0x18`..`0x110` and value offsets matched, 403/302 replay split, 242 oracle lines reproduced. `cargo test` for `node115-abci`: 125 passed, 0 failed, 1 ignored, including the 2 new tests.
- The tree arm's order is not established: the six iterator bodies (`0x51362c0`, `0x513cef0`, `0x51373b0`, `0x513b200`, `0x5136b10`, `0x5137e70`) are not decoded here. `NativeMap::Tree` takes entries in iterator order as given.
- Which arm a map uses in a real state, and whether its ring is kept sorted, depend on insertion code that is not covered. No captured tracker state was used, so no production root is claimed.
- Next: decode one tree iterator (for example `0x51362c0`, u64 keys) against `RE-009-node115-quantity-tree-iterator-cursor`, so the tree arm can be built from node layouts rather than given in order.
