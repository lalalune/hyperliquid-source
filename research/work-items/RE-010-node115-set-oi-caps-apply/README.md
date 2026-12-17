# RE-010 #3920: What does the #115 setOpenInterestCaps body write into a HIP-3 row's `asset_to_oi_cap`?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `05ea8a849a8419aa42416a97e8d174e0be2baad8` (origin/main when the trace
  began). No reference source was used.
- Claim status:
  - Observation: the records in [`oracle.tsv`](oracle.tsv). Each one comes from
    running `0x2c44900` and the map code it calls from their own bytes in
    `tools/x86_115.py`. The interpreter only reads the ELF; the captured node is
    never executed.
  - Inference: the container names (VecDeque, B-tree) and the callee role names
    in `verify.py`.
  - The Rust method is independently written and only compared with the oracle.
- Scope included:
  - the raw 7 (selector `0x0e`, setOpenInterestCaps) body from `0x2c48fb3` to
    the map write;
  - the apply step `0x2c44900` with map insert `0x2dc3ef0` and map remove `0x2dcd2b0`
    on ring-form maps;
  - the B-tree-to-ring conversion before an insert.
- Scope excluded:
  - the action conversion stages `0x24a4e60` and `0x2c4efa0` (coin to asset);
  - B-tree inserts (32 or more entries);
  - the ring-to-B-tree conversion;
  - the B-tree form of the resolved caps;
  - any progress gate.

## Answer

After authorization the raw 7 body (`0x2c48fb3`) calls three functions:
1. `0x24a4e60` on the action's 32-byte cap container;
2. `0x2c4efa0` with the context;
3. `0x2c44900`, with rdi = `[ctx+0x7c8]` (PerpDex rows) and rsi = `[ctx+0x7d0]`
   (row count) (`0x2c4912b`).

`0x2c44900` walks the resolved caps. They are 24-byte `(asset, Option tag, cap)`
entries, taken in container order. For each one:

| step | code | effect |
| --- | --- | --- |
| row index | `0x2c44a8c..0x2c44aa1` | `asset / 10000` (multiply by `0x346dc5d63886594b`, shift 75) |
| bounds | `0x2c44aa5` | index ≥ row count: `unwrap` panic on status `0x156` (`0x2c44be5`) |
| row | `0x2c44ac6` | rows + index × `0x510` |
| Main | `0x2c44ada` | row +0x378 == 2^63: entry skipped |
| map | `0x2c44ae7` | `[row+0x4a0] + 0x30` (schema `asset_to_oi_cap`) |
| `Some(cap)` | `0x2c44b01` | `0x2dc3ef0(map, asset, cap)` |
| `None` | `0x2c44a05` | `0x2dcd2b0(map, &asset)` |

The key stored is the whole 64-bit asset word, and the value is the cap word.

- **New key.** The VecDeque insert `0x24b9e30` writes the key at `0x24b9f14` and
  the value at `0x24b9f18`, at the index that the key search `0x24c5280` returns.
- **Existing key.** Only the value is rewritten, at `0x2dc425e`.
- **Order.** Every ring stays in ascending key order. So for maps this action
  writes, the order of the Rust `BTreeMap` matches #115. This settles the
  ring-order question left open by `RE-007-node115-oi-state-emulation`.
- **Form.** `0x2dc3ef0` turns a B-tree map with fewer than 32 entries into a ring
  before inserting (`0x23744a0`). A ring that held 63 entries before the insert
  stays a ring at 64.
- **Allocation.** An empty ring allocates 4 slots (64 bytes) on its first insert.
  A full ring grows by `realloc` (64 → 128 bytes). The caps container is freed
  after the loop.

## Evidence

[`validation.txt`](validation.txt) lists the FDE extents and body SHA-256 of all
12 executed functions. The 10 vectors take 6,578 interpreter steps:

| vector | caps (asset:cap, `-` = None) | result |
| --- | --- | --- |
| apply | 5:9; 10001:50; 10002:-; 20005:7 | Main untouched; row 1 {10001:50, 10003:4}; row 2 gains 20005:7 |
| overwrite | 10001:2; 10004:0 | values replaced in place (`0x2dc425e`) |
| remove-absent | 10009:-; 10000:- | unchanged |
| remove-to-empty | 10001:- | empty ring |
| middle-wrap | 10002:2; 10004:4 into a wrapped cap-4 ring | `realloc` 64→128, five sorted entries |
| empty-map | 19999:1; 10000:2^64−1 | `malloc` 64, sorted |
| main-only | 0:1; 9999:- | nothing written |
| grow-64 | 10100:100 into 63 entries | ring of 64 |
| tree-31 | 10001:7 into a 31-entry B-tree | converted to a ring of 32 (`malloc` 496) |
| panic | 10001:1; 20001:2 with two rows | first entry applied, then the `0x156` unwrap panic |

## Negative controls

- **Code bytes:** 7 of 7 single-byte patches change records:
  - the row-index shift: 8/10;
  - the Main sentinel offset: 2/10;
  - the map field offset: 9/10;
  - the Option-tag branch: 9/10;
  - the row stride: 9/10;
  - the two form thresholds: 1/10 each, because each reaches the unmodelled B-tree path.
- **Digest:** `verify.py` refuses an input with another digest.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-set-oi-caps-apply/verify.py
sh research/work-items/RE-010-node115-set-oi-caps-apply/replay.sh
```

## Implementation and comparison

`DexRegistry::apply_open_interest_caps(&mut self, &[(u64, Option<u64>)])` in
`src/dex-registry/src/registry.rs` applies entries in order:
- PDI = `asset / 10000`;
- Main rows are skipped;
- `Some` inserts or replaces, and `None` removes.

`src/dex-registry/tests/oi_caps_apply_emulated.rs` replays all 10 records. It
checks every HIP-3 map, that the Main rows are untouched, and that each #115
ring is ascending.

## Results and limitations

- **Failure mode differs.** #115 panics on an out-of-range row. The Rust method
  returns `UnknownPdi` instead, with the earlier entries applied.
- **Asset numbering.** Whether the resolved asset words are `pdi * 10000 + index`
  depends on `0x2c4efa0`, which is not traced here.
- **Not exercised:** B-tree inserts, the ring-to-B-tree conversion, and the
  B-tree form of the caps (`0x2391270`).
- **Next question:** how `0x2c4efa0` maps each coin to its asset word, and what
  it rejects.
