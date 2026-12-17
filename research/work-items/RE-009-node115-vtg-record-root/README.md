# RE-009: #115 slot 32 `vtg` subtree with populated records

- Component ID: abci (issue #3923), task RE-009. Question: which bytes does a `vtg` tracker (exchange slot 32) with records send to the ABCI state root, as far as that is computable without the unmapped value P? `RE-009-node115-rmp-vtg-empty-root` covers only an empty records map. `RE-009-node115-tracker-map-traversal` covers the order in which the records map visitor hands records over, but not what the records write.
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: `38ea2d5bebba9dffb179aef42ad7de3485052142` (origin/main when the packet was made).
- Claim status: `verify.py` re-derives these observations from the ELF: the FDE extents and body digests of 30 functions, ten five-word descriptors, 13 relocated call slots and the `memcpy` import, and 81 instructions. It also interprets the target bytes with `tools/x86_115.py` and checks that the collector trees they build equal an independent model in 65 runs, with controls and two byte mutations. Inferences: the field labels (`Option<P>`, map, set) and that dword 0x86 is the `None` niche. The emulated paths do not read P, and the `Some` arm does. The binary was not executed.
- Scope included: the slot visitor `0x57c0c70`, the runner `0x4e1bea0`, the record visitor `0x534b990`, the Option visitor `0x532e630`, the map value visitor `0x534b640` and the constructors and byte writers below them. The packet derives a root fixture for records whose Option is `None` and whose `+0xf0` map is empty, plus subtrees for map values with populated sets. A Rust model with tests is included.
- Scope excluded: P (0xf0 bytes, descriptor `0x649c858`). Its visitor `0x4719570` is not mapped. It dispatches on the qword at `+0` through the jump table at `0x7d972c`: the index is the qword minus 0x14, or 0x4d when the qword is below 0x14 (`0x471957a`..`0x471959b`). 0x4d is that variant's entry, not a bound: the first 114 table entries land inside the function and the 115th does not. That fits tags 0x14..0x85, ending just below the Option's `None` niche 0x86 (an inference). Records with `Some` or a non-empty `+0xf0` map are therefore excluded. So are captured state, insertion and update rules, checkpoint decoding of slot 32 and the full root. No gate or progress change.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0:

```
python3 -B research/work-items/RE-009-node115-vtg-record-root/verify.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test vtg_tracker_root
```

`verify.py` imports `tools/x86_115.py`, `tools/elf_index.py`, Capstone and `emulate.py`, `reference.py` from `RE-009-node115-tracker-map-traversal` (SHA-256 pinned). It also imports `emulate_vtg.py` and `vtg_reference.py` from this packet. `vtg_reference.py` loads the BLAKE3, reduction and MessagePack helpers of `RE-009-node115-hash-signature-tracker-root/reference.py` by path (pinned) and runs their six published BLAKE3 vectors. `verify.py` rebuilds `records.json` and `oracle.tsv` and compares them with the committed files (`--write` regenerates them). It takes about 2 seconds. `offline-log.txt` holds the outputs.

## Evidence

**Collector nodes.** A node is three words. Word 0 is `0x8000000000000001` for an absent child and `0x8000000000000000` for a leaf; word 1 of a leaf points to a 0x798-byte writer. Otherwise the node is a branch: word 0 is the child-vector capacity, word 1 the children (0x18 bytes each) and word 2 the child count. A descriptor is five words: drop, size, align, visit (`+0x18`) and create (`+0x20`).

| Descriptor | Size, align | Visit | Create | Role |
|---|---|---|---|---|
| `0x64a61d8` | 0x18, 8 | `0x141b610` | `0x141b600` | name string |
| `0x64a6250` | 0, 1 | `0x14ceac0` | `0x14ceaa0` | zero-width field |
| `0x64a6278` | 0x20, 8 | `0x4da1ba0` | `0x4d9db00` | records map |
| `0x649cab0` | 0, 1 | `0x4d3f7f0` | `0x1419df0` | zero-sized key or set value |
| `0x649cad8` | 0x110, 8 | `0x534b990` | `0x534b800` | record |
| `0x649a6f0` | 8, 8 | `0x14199b0` | `0x14196d0` | u64 count |
| `0x649c858` | 0xf0, 8 | `0x4719570` | `0x47194f0` | P (not mapped) |
| `0x649c880` | 0x40, 8 | `0x534b640` | `0x534b5f0` | `+0xf0` map value |
| `0x649c768` | 0x20, 1 | `0x44eade0` | `0x44e7ec0` | 32-byte key |
| `0x649cb00` | 0x14, 1 | `0x14ce9f0` | `0x14ce9e0` | 20-byte key |

**Runner.** `0x4e1bea0` returns 1 for a leaf node (`0x4e1beb0`) and 3 unless the node has three children (`0x4e1bebb`). For list j it creates child j through descriptor `+0x20` (`0x4e1bf4e`) while the child is absent. It then calls descriptor `+0x18` on the child for each item (`0x4e1bf17`) and stops at a result other than 4. `0x57c0c70` passes three one-item lists: tracker `+0x00` with `0x64a61d8`, `+0x38` with `0x64a6250` and `+0x18` with `0x64a6278` (`0x57c0c7c`..`0x57c0cf3`).

**Leaves and the zero-sized key.** `0x1419df0`, `0x14196d0` and `0x141a020` are one body after normalization (100 instructions). Each allocates the writer (`mov edi, 0x798`) and a 0x8000-byte buffer. It stores capacity 0x8000, length 0 and poison flag 0 at `+0x18`, loads the hasher state from the BLAKE3 IV at `0x457ae0`, then returns a leaf node (`0x1419fc9`). `0x4d3f7f0` is the whole 12-byte function `xor eax, eax; cmp rax, [rsi]; seto al; shl al, 2; ret`. It returns 4 only for a leaf and writes nothing. The reducer `0x141a250` updates the hasher only when the leaf length is non-zero (`test r13, r13` / `je` at `0x141a2bf`) and always finalizes (`0x141a2e8`). Once one record exists, the key column `[32,2,0]` is therefore BLAKE3 of no bytes, `af1349b9...3262`.

**Record.** `0x534b990` returns 1 for a leaf and 3 unless the node has two children (`0x534b9a9`, `0x534b9b4`). If child 0 is absent it allocates two absent children inline (`0x534b9cb`..`0x534ba0e`) and calls `0x532e630` on record `+0x00`. It then creates child 1 with `0x4d9db00` (three absent children) if absent and calls `0x4d9ead0` on record `+0xf0` (`0x534ba25`..`0x534ba5a`).

**Option.** `0x532e630` compares the dword at `+0` with 0x86 (`0x532e645`).

- Equal (`None`): it puts 1 in a stack qword (`0x532e64d`). A leaf node returns 1, and fewer than two children return 2. It then creates child 1 through slot `0x64df560` (`0x14196d0`, call `0x532e68a`) and appends LE64(1) through slot `0x64df538` (`0x14199b0`, `0x532e74f`).
- Otherwise: it puts 0 in the stack qword (`0x532e6ae`), creates child 0 through `0x64e69c8` (`0x47194f0`) and visits the payload through `0x64e69d0` (`0x4719570`, `0x532e709`). It then appends LE64(0) into child 1.

**Zero-width field and name.** `0x14ceaa0` creates a branch with no children. `0x14ceac0` returns 4 only for such a branch (`cmp qword ptr [rsi + 0x10], 1; adc al, 3`), 3 for any child and 1 for a leaf. `[32,1]` is therefore an empty nested row. The name leaf is LE64(byte length) followed by the bytes, the corrected rule of `RE-009-node115-rmp-vtg-empty-root`. The emulation now shows it: the name "验证" gives `0600000000000000e9aa8ce8af81`.

**Map value.** `0x534b640` returns 1 for a leaf and 3 unless the node has two children. It visits the set at `+0x00` with `0x4da3220` into child 0 and the set at `+0x20` with `0x4da1f60` into child 1, creating each child with `0x4d9db00` (`0x534b67b`..`0x534b6d3`). Their keys go through `0x649c768` (thunk `0x44eade0` to the 32-byte writer `0x141bb50`) and `0x649cb00` (`0x14ce9f0` to the 20-byte writer `0x141b9b0`); their values through the zero-sized `0x649cab0`.

**Resulting subtree** for n records with `None` and an empty `+0xf0` map (`(k)` is a branch with k children):

```
[32] (3)
 [0] LE64(len(name)) || name
 [1] (0)                         empty branch
 [2] (3)                         records map
  [0] no bytes                   only if n > 0: BLAKE3('')
  [1] (2)                        only if n > 0
   [0] (2): [1] LE64(1) x n      Option None
   [1] (3): [2] LE64(0) x n      empty +0xf0 map: count leaf only
  [2] LE64(n)
map value (2): [0] (3) 32-byte keys | no bytes | LE64(count); [1] (3) 20-byte keys | no bytes | LE64(count)
```

A set with no keys keeps only its count leaf.

**Emulation** (`emulate_vtg.py`). The records map hand-over comes from `emulate.Emulator` with the tree iterator `0x5137e70` executed. Each run captures the key, value and count lists. The handed-over records must be the slots of `reference.native_indices` (ring) or the in-order node slots (tree). Their descriptors must be `0x649cab0`, `0x649cad8` and `0x649a6f0`, and the count must equal the map's count word. The count entry points into the visitor's frame, which is dead after the call, so the captured value is re-homed before the real runner is run on the lists. The same interpreter then runs 28 functions on their own bytes (`emulate_vtg.REAL`), and the thunk targets behind them. Every `R_X86_64_RELATIVE` slot holds its addend (load base 0), and GLOB_DAT `0x64df508` is `memcpy`. The BLAKE3 platform probe `0x160bee0` returns 1; its value is only stored at writer `+0x8b`. These hooks stop the run: the full-buffer append `0x141adb0`, the hasher update `0x160b3a0`, P create and visit, and the iterators' panic slots. The tree is read back from interpreter memory, and every allocation must be freed or reachable from it.

- Hand-over and runner replay: 17 runs. Counts are 0, 1, 2, 3 and 35, with rings of capacity n + 1 at heads 0, n/2 and n (wrapped) and trees of shapes 1, 2, 3 and three full leaves (35), plus an empty tree.
- Whole slot from `0x57c0c70`: 30 runs (names "", "vtg" and "验证" × five counts × ring/tree).
- Map value: 18 runs (six key-count cases × ring/ring, tree/ring and ring/tree).

Inner maps alternate between an empty ring `(0, 8, 0, 0)` and an empty tree `(1<<63, 0, 0, 0)`. Record bytes after the tag dword are a per-record pattern. Every tree equals `vtg_reference.py`.

**Controls.**

- Tags 0x0, 0x1, 0x85, 0x87, 0x186 and 0xffffff86 reach P create, and so does an inner ring with one entry.
- 19 result codes, for example record on a leaf, one, three and two children → 1, 3, 3, 4; zero-width visit on a leaf, one and zero children → 1, 3, 4.
- Patching the `None` discriminant immediate at `0x532e652` from 1 to 2 gives LE64(2) leaves, and the subtree no longer equals the model.
- Patching the compare immediate at `0x532e647` from 0x86 to 0x85 sends `None` records to P create.

## Implementation and comparison

- `src/node115-abci/src/abci_hash/vtg_tracker.rs`: `VtgTrackerRootInput`, `VtgRecord`, `VtgEntryValue`, `reduce_vtg_tracker` and `reduce_entry_value`. `UnmappedP` has no values, so `Some` and map entries cannot be built until P is mapped. The collector builder of `signature_tracker.rs` is now `pub(super)`; its behaviour is unchanged.
- `src/node115-abci/tests/vtg_tracker_root.rs`: the 15 slot 32 rows and 6 map value rows of `oracle.tsv` (preimage and BLAKE3). It also checks that a row-by-row spelling equals the model and that eight alternatives change the root: unprefixed name, absent zero-width branch, absent key column, `None` as LE64(0), `None` written once, absent inner map node, count ±1. The empty-map case equals the shape of `RE-009-node115-rmp-vtg-empty-root`, and a set's zero-sized value column is needed.

## Results and limitations

- `verify.py` passes: 30 functions, 10 descriptors, 13 slots, 81 instructions, the three leaf constructors as one normalized body of 100 instructions and the BLAKE3 IV at `0x457ae0`. The 65 emulated runs equal the model, all controls and both mutations behave as stated, and 21 oracle lines are reproduced. `cargo test`: see `offline-log.txt`.
- The inputs are synthetic images, not captured `vtg` state. Whether real records have `None` and empty maps is not known, so no production root is claimed. All records of the fixture are identical, so its roots do not depend on the hand-over order.
- The reducer and BLAKE3 are not emulated. Roots use the reduction rule and hash of `RE-009-node115-hash-signature-tracker-root`; this packet re-checks the leaf-arm instructions only.
- Next: map P's visitor `0x4719570` (5,338-byte FDE, 114 jump-table entries at `0x7d972c`, entry 0x4d for the variant whose own data fills the tag word), starting with the arms whose fields are fixed-width. That unlocks `Some` records and non-empty `+0xf0` maps.
