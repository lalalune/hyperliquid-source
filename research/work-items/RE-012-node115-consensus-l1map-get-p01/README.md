# RE-012 node #115: two consensus lookups in a u64-keyed `L1Map` field

Issue #3927 (node-runtime-p01 part list). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** `verify.py` builds `harness/` with rustc 1.95.0 and finds two compiled functions whose bytes equal two
complete `.eh_frame` FDEs of #115 outside one 4-byte call field each (462 bytes, 8 relocation bytes,
0 other differences). See `offline.log` for the double build and the self-test.

| Start | Bytes | Compiled stand-in | Call destination (registered) |
| --- | ---: | --- | --- |
| `0x2caccd0` | 222 | `l1get::v12::Owner::get` (value 12 bytes, align 4) | `0x24c89a0` `VecDeque::binary_search_by` |
| `0x2cacbe0` | 240 | `l1get::v32::Owner::get` (value 32 bytes, align 8) | `0x24c5f50` `VecDeque::binary_search_by` |

The compiled `binary_search_by` callees also equal the #115 bytes at both call destinations (284 bytes each,
0 differing bytes; printed as `callee:` lines by a build run of `verify.py`). The call fields of `placed.bin` are
filled with the destinations decoded from #115 operands, not linked; every other byte is compiled.

## Observations
- Both functions take `(&Owner, &u64)` and return `Option<&V>`. The map is the `L1Map` enum at `self+0x20`
  (`Small(VecDeque)` / `Large(BTreeMap)`, niche in the ring capacity: `neg`/`jno`).
- The tree search reads `len` at node `+0xe6` (12-byte values) and `+0x1c2` (32-byte values); ring rows are 24 and 40 bytes.
- Each function has one caller, both inside `0x2e098e0` (30,816 bytes, at `+0x1d5c` and `+0x549d`), whose panic
  locations name `node/src/consensus/state.rs`, `signature_tracker.rs`, `mempool.rs` and `timer.rs`.

## Inferences
- Owner is `consensus`: a non-generic consensus method into which `base/src/l1_map` `L1Map::get` was inlined.
- `L1Map` source is the unchanged `l1_map.rs` of RE-001-node115-alt-l1map-insert (included by a path attribute).

## Unknowns
- The real owning struct, its other fields, the method name and the value types. `[u32; 3]` and `[u64; 4]` are layout
  stand-ins; only size and alignment reach this code. `repr(C)` with a 32-byte head only places the map at +0x20.

## Build recipe
One module per owner and `codegen-units = 256` (thin LTO): `binary_search_by` then lands in another codegen unit and
stays out of line, as in #115. In one codegen unit LLVM inlines it (493/509-byte bodies, no match).

Run: `python3 verify.py --double-build` (needs cargo +1.95.0, offline) and `python3 verify.py --self-test` (no build).
