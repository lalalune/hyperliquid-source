# RE-009: #115 tracker map traversal, ring and tree arms (root slots 32, 56, 57)

- Component ID: abci (issue #3923), task RE-009. Question: in which order do the map visitors on the mapped paths of the slot 32 `vtg` tracker and the slot 56/57 hash-signature trackers hand map entries to their collector, and how do they read the map's physical layout? `RE-009-node115-hash-signature-tracker-root` took that order as an input and left "the choice between tree and ring traversal and the per-container order" open.
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: `f1ccb1fab467b1d4d3291111fc3398509a4d97b5` (origin/main when the packet was made); corrected after review on `7216149f8`.
- Claim status: observations re-derived by `verify.py` from the ELF: FDE extents and body digests of twelve field-bound visitors and six further visitors; one shared dispatch template (43 normalized instructions) and one shared element-loop template (22) for all of them except the register variant `0x4da3220`; reachability of the three slot 32 visitors and the six further visitors; and a byte emulation of all eighteen visitors (`tools/x86_115.py`) that binds each stride, value offset, descriptor triple, tree-iterator call and runner call and checks the ring arm on 705 layouts per visitor; and the tree arm of all eighteen run with their twelve tree iterators executed on node images laid out as each iterator's instructions read them, which yields the in-order (node, index) sequence. Inferences: the meaning of the four map words (ring capacity/buffer/head/count versus tree tag/root/height/count), that the node layout is the standard library's B-tree with eleven-entry nodes, and therefore ascending key order for a map that keeps the search-tree invariant. The binary was not executed.
- Scope included: the container dispatch and the element loop of the visitors below, the ring arm of each visitor run on its own bytes, an exact 64-bit replay of the ring arm, a host-boundary model and a Rust helper with tests. The tree iterators are executed only as far as the emulated trees reach; key comparison is not involved. Scope excluded: the key and value visitors (the slot 56/57 ones are mapped in `RE-009-node115-hash-signature-tracker-root`), the 0xf0-byte key of the slot 32 record map (visitor `0x4719570`, not mapped), insertion and update rules that decide which arm a map uses, captured state. No gate or progress change.

## Correction after review

The first version (commit `b134a5de1`), its `verify.py` docstring and the `NativeMap` doc comment said that all nine map visitors under root slots 32, 56 and 57 share the template. That was wrong. Review found more map visitors under slot 32, and they were confirmed here:

- The `vtg` record value (descriptor `0x649cad8`, size `0x110`, visit `0x534b990`) holds a map at `+0xf0` visited by `0x4d9ead0`.
- That map's 0x40-byte value (`0x649c880`, visit `0x534b640`) holds two sets, visited by `0x4da3220` (`+0x00`) and `0x4da1f60` (`+0x20`).
- Six visitors under the record map's 0xf0-byte key visitor `0x4719570` call runner copy `0x41adc70`.

`0x4d9ead0`, `0x4da1f60` and the six reduce to the same text templates. `0x4da3220` does not, only because of its register allocation: it keeps the tag in `rbx` and word 0 in `r15`, holds the count in `rsi` and scales by `shl 5`. Its arms are checked by emulation instead. The nine-visitor enumeration is withdrawn. The twelve visitors below are all the visitors bound on the mapped paths of the three slots. The six visitors under `0x4719570` are recorded without a field. Others may exist in the unmapped part of the key.

| Visitor | FDE end | Stride | Value offset | Tree iterator | Field |
|---|---|---|---|---|---|
| `0x4da1ba0` | `0x4da1f56` | `0x110` | `0x0` | `0x5137e70` | slot 32 `vtg` `+0x18` records (zero-sized key) |
| `0x4d9ead0` | `0x4d9ee9a` | `0x130` | `0xf0` | `0x513ab90` | slot 32 record `+0xf0` map: 0xf0-byte key, 0x40-byte value |
| `0x4da3220` | `0x4da35d7` | `0x20` | `0x20` | `0x513ba50` | that value `+0x00`: set of 32-byte keys (register variant) |
| `0x4da1f60` | `0x4da2317` | `0x14` | `0x14` | `0x5138730` | that value `+0x20`: set of 20-byte keys |
| `0x4da0520` | `0x4da08d7` | `0x50` | `0x8` | `0x51362c0` | slot 56 inner tracker `+0x18` heights |
| `0x4d9eea0` | `0x4d9f257` | `0x50` | `0x8` | `0x51362c0` | slot 57 inner tracker `+0x18` heights |
| `0x4d9f620` | `0x4d9f9d7` | `0x60` | `0x20` | `0x513cef0` | slot 56 height record `+0x00` votes |
| `0x4d9f9e0` | `0x4d9fd97` | `0x60` | `0x20` | `0x513cef0` | slot 57 height record `+0x00` votes |
| `0x4d9dbc0` | `0x4d9df77` | `0x68` | `0x20` | `0x51373b0` | signature set `+0x00` keyed |
| `0x4da35e0` | `0x4da3997` | `0x60` | `0x18` | `0x513b200` | signature set `+0x20`; qrs element `+0x28` |
| `0x4da0160` | `0x4da0517` | `0x60` | `0x18` | `0x513b200` | qrs element `+0x08` |
| `0x4da2320` | `0x4da26d7` | `0x18` | `0x8` | `0x5136b10` | slots 56/57 tracker `+0x60` htm |

The visitors below `0x4719570` (runner `0x41adc70`, fields not mapped) are `0x3c56810`, `0x3c5d4f0`, `0x3c5f2f0` and `0x3c67a00` (stride `0x30`, value `+0x18`, iterator `0x37c3fe0`), `0x3c5eb70` (`0x38`, `+0x8`, `0x37c96c0`) and `0x3c61ff0` (`0x48`, `+0x18`, `0x37cc510`). Their FDE ends, digests and loop addresses are in `records.json`. `records.json` also holds each reachability hop, which `verify.py` re-derives: a `lea` of a descriptor whose visit word (`+0x18`) is the next function, or a direct call or jump. For example, `0x4d9ead0` loads `0x649c858` at `0x4d9ec7b` (visit `0x4719570`). `0x4719570` loads `0x6494168` at `0x471a807` (visit `0x451d140`), and `0x451d140` jumps to `0x3c56810`.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0:

```
python3 -B research/work-items/RE-009-node115-tracker-map-traversal/verify.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test tracker_map_traversal
```

`verify.py` imports `tools/elf_index.py`, `tools/fde_extents.py`, `tools/x86_115.py`, Capstone, `reference.py` and `emulate.py`. It rebuilds `records.json` and `oracle.tsv` and compares them with the committed files (`--write` regenerates them). It takes about 17 seconds. `offline-log.txt` holds the outputs.

## Evidence

**Map words.** Each visitor reads the count from `[map + 0x18]` and word 0 from `[map]`, and builds the tag `0x8000000000000000` as `movabs reg, 0x7ffffffffffffff8; add reg, 8` (for `0x4da1ba0`: `0x4da1bb1`, `0x4da1bb5`, `0x4da1bf2`, `0x4da1bf5`). `cmp rbx, r15` (`0x4da1c54`; `cmp r15, rbx` at `0x4da32d4` in the variant) selects the arm.

**Tree arm** (word 0 equals the tag). It loads the root from `[map + 8]` and the height from `[map + 0x10]`, sets the iterator state to `root != 0` and the remaining count to the count word only for a non-null root (`setne dl; cmove r8, rcx`). Every later element comes from a direct call to the visitor's tree iterator with the state at `rsp + 0x40`. The nine state words `rsp + 0x40..0x88` are the state flag, zero, root, height, the flag again, zero, root, height and the remaining count (`0x4da1d10`..`0x4da1d3c`), a front and a back handle. The iterator `0x51362c0` returns nothing once the remaining count `[state + 0x40]` is zero, and otherwise decrements it. It requires the front flag (`cmp dword ptr [rdi], 1`). For an unopened front (`[state + 8]` zero), it descends `height` times through edge 0 (`[node + 0x380]`). It then climbs while the index is not below the node length (`[node + 0x37a]`), taking the parent (`[node]`) and its index (`[node + 0x378]`) and raising the height. The parent is null only past the last entry, which calls the panic slot at `0x51364bd`. The entry's key (`node + 8 + 8·i`) and value (`node + 0x60 + 0x48·i`) are returned. The next front handle is the following leaf edge, reached by descending from edge `i + 1` on internal nodes.

**Tree emulation.** `emulate.iterator_layout` reads each iterator's parent, parent-index, length and edge offsets from its ascend loop (`cmp cx, word ptr [parent + len]`, the parent-index `movzx` and the parent load before it) and its descent (the most frequent qword displacement). All twelve iterators have this shape (125 to 128 instructions); `records.json` keeps the twelve layouts. For example, the parent is at `+0x0` for `0x51362c0` but at `+0xbb0` for `0x5137e70`, whose values come first. `emulate.Tree` writes only those fields; keys and values stay unwritten. Each visitor then runs on a tree-tagged map with its iterator executed:

- A two-entry leaf fixes the key and value addresses as node + offset + index × size. For `0x51362c0` this gives `8`, `8`, `0x60`, `0x48`, which `verify.py` matches with the return block at `0x5136481`..`0x513648d`. For the zero-sized `vtg` key it gives size 0 at `+0xbbc`.
- Seven shapes are run: leaves of 1 and 11 entries, height 1 with 2 to 12 leaves, and height 2 with small and full nodes. With every prefix count (selected counts for the 143-entry tree), all eighteen visitors hand over exactly the in-order sequence: subtree of edge 0, entry 0, subtree of edge 1, and so on (1,422 runs).
- One entry more than the tree holds reaches the iterator's panic slot rather than wrapping.
- A null root with a non-zero count hands over nothing.
- Mutation control: in `0x51362c0`, `lea rsi, [rcx + 1]` (`0x5136422`) patched to `+ 2` fails 56 of the 79 runs for `0x4da0520`.

**Ring arm** (any other word 0, the capacity). A zero count leaves both spans empty without reading the head. Otherwise the head `[map + 0x10]` is reduced by the capacity once (`cmp rcx, rbx; cmovae rax, rbx; sub rcx, rax`). If the count exceeds `capacity - first` (`sub rdx, rax; ja`, unsigned), the spans are `[first, capacity)` and `[0, count - (capacity - first))`; otherwise `[first, first + count)` and an empty second span. The three indices are scaled by the stride and added to the buffer `[map + 8]` (`imul` by `0x68`/`0x110`/`0x130`, or `lea`/`shl`-based forms; `verify.py` computes the multiplier). The same nine stores then write state 2, the first span, the buffer and the second span's end, followed by zero, the first span's end, the buffer and the count.

**Loop.** State 2 takes the slice path (`0x4da1d82` in `0x4da1ba0`). The cursor advances by the stride until it equals the first span's end, then the second span is moved into the first and iteration continues. The key pointer is the element, the value pointer is the element plus the value offset (`lea rbp, [r13 + off]`, or `mov rbp, r13` for the zero-sized `vtg` key). Keys and values are then passed to runner `0x4e1bea0` (or `0x41adc70`) with the count, as described in the earlier packet.

**Shared template.** After branch targets are replaced by window labels, the scaling block is collapsed and the state register (`rdi` or `rsi`) is renamed, seventeen dispatch windows and loop windows are identical. The qrs vector visitor `0x5ab9e60` does not reduce to the template (control). `0x4da3220` is checked not to reduce to it. `records.json` keeps its arm-selection instructions: `movabs rbx` at `0x4da3235`, `mov r15, [rdi]` at `0x4da3272`, `cmovae rcx, r15` at `0x4da32f1`, and `mov rcx, rsi; sub rcx, rdx` before the `ja`.

**Emulation.** `emulate.py` runs each visitor from its entry with `tools/x86_115.py` on a heap map image until it calls its runner. The allocator slots resolve through `R_X86_64_RELATIVE`: `0x64df480` to allocate (`0x6355830`) and `0x64df4a0` to free (`0x635de30`). `0x64df498` (`0x141e264`, capacity overflow) and `0x64e4d40` (`0x43bbbf0`, vector growth) must not be reached. The tree iterator is a stub that must not be reached on a ring map. The runner hook reads the visitor's key list, value list and count list (pointer and descriptor pairs). Checks for each visitor:

- a full two-slot ring gives the stride and the value offset in the table;
- every key, value and count descriptor is one constant, and the count entry points to the count word;
- every buffer the visitor allocated is freed;
- the runner result is returned;
- for all 705 layouts of `reference.cases(7)` (capacity 0..7, heads 0..2·capacity+2 and near 2^64, counts 0..capacity+2), the slots handed over, as signed offsets from the buffer divided by the stride, equal `reference.native_indices`;
- a tree-tagged map with one entry calls the declared tree iterator.

This holds for all eighteen visitors, `0x4da3220` included (12,690 runs). Mutation control: with `cmovae` patched to `cmovb` (`0x4da1c6d` in `0x4da1ba0`, `0x4da32f1` in `0x4da3220`), 574 of the 705 layouts disagree in each.

**Replay.** `reference.native_indices` replays the dispatch with 64-bit wrapping and reads each span until the cursor equals its end. On every layout above it equals the host model `visit_indices` where the model accepts (403 layouts). Every layout the model rejects (302) makes the native loop read outside the backing or repeat a slot. Accepted: a zero count with any head, or a count at most the capacity with a head at most 2·capacity. A head of exactly 2·capacity reads from slot 0, as the native code does. The accepted rows of `oracle.tsv` are therefore the order the visitor bytes produce.

## Implementation and comparison

- `src/node115-abci/src/abci_hash/signature_tracker.rs`: `NATIVE_MAP_TREE_TAG`, `NativeMap` (ring slots with head and count, or tree entries in iterator order) with `visit_order`, and `ring_visit_indices`. `SignatureTrackerRootInput` is unchanged; callers linearize each map with `visit_order`.
- `src/node115-abci/tests/tracker_map_traversal.rs` checks `ring_visit_indices` against all 242 `oracle.tsv` rows (capacity 0..4, including rejections). It feeds a wrapped four-slot height ring (head 3, count 3) through `reduce_signature_tracker`. Controls: the physical slot order gives a different root; a changed unused slot does not; head 7 reads like head 3 (one reduction); head 11 and count 5 are rejected.

## Results and limitations

- `verify.py`: 12 field-bound and 6 further visitors; 17 share both templates and `0x4da3220` is a register variant. 9 reachability chains re-derived. 18 visitors emulated, with 705 layouts each equal to the replay. The tree arm runs in order on 1,422 runs. Mutation controls: 574, 574 and 56 failures. Replay split 403/302; 242 oracle lines reproduced. `cargo test` for `node115-abci`: see `offline-log.txt`.
- The tree arm hands entries over in in-order node order. That is ascending key order only if the map's insertion code keeps the B-tree search invariant, and no insertion code was read. `NativeMap::Tree` therefore still takes the entries already in that order.
- The emulation uses controlled heap images, not captured state. Which arm a map uses in a real state, and whether its ring is kept sorted, depend on insertion code that is not covered. No production root is claimed.
- Next: map the slot 32 `vtg` record (`0x534b990`) and the 0xf0-byte key visitor `0x4719570`, then feed a populated slot 32 shape through both arms.
