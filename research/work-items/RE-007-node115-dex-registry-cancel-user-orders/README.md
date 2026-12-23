# RE-007 · node #115 dex-registry: cancel the orders of a user in one perp dex, the spot books, or everywhere (0x54dd4f0)

- Component / issue: `dex-registry` (#3920). The owner table (RE-001-node115-function-owners) gives `component:dex-registry` (inlined-location); the unwrap Location names `l1/src/dex_registry/perp_dex.rs`. Direct callers: `0x5397b50`, `0x54a9c70`, `0x558b2e0` and `0x55ac680` (RE-007-node115-dex-registry-cancel-assets, which passes `Some(Perp(key)), 0x10, true`).
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (static comparison only; the node is never run)
- Toolchain: rustc 1.95.0, cargo release, opt-level 3, overflow checks on, codegen-units 16, ThinLTO, `CARGO_INCREMENTAL=0`, global allocator `tikv-jemallocator` 0.6.1 (the only dependency)

## Result

One previously uncompared `.eh_frame` FDE matches outside its relocation fields (`verify.py` output in `offline.log`):

| FDE | Bytes | Raw equal / relocation B | Window id |
|---|---:|---:|---|
| `0x54dd4f0..0x54dd9fa` | 1,290 | 1,184 / 128 | `node115-fp-dexreg-cancel-user-orders-54dd4f0` |

For every byte outside a relocation field, `verify.py` flips it and checks that the comparison then fails (1,162 single-byte changes rejected).
The 32 relocation fields are filled by the linker. Their #115 values are decoded from the target and listed in `records.json` (`operands`); they are not compiled.

## What the function does (observations)

Signature shape: `(st: &mut State, user: &[u8; 20], target: Option<Asset> in rdx/rcx, reason: u8, flag: bool)` with `Asset = Perp(usize) | Spot(usize)` and `None` in the niche tag 2.

- `Some(Perp(asset))`: `dex = asset / 10000`, `st.perp_dexes.get_mut(dex).ok_or(0x156).unwrap()` (Vec at `+0x4630`, stride `0x200`, drop copy `0x42320d0`), `fills = Vec::new()` (element `0x2b8` B), `cancel_perp_orders_for_user({ user, asset: Some(asset), reason, flag, books: pd, tracker: &mut pd[+0x188], st, &mut fills })` (`0x50d7f20`), then `finish(fills, dex, st)` (`0x593b2f0`).
- `Some(Spot(asset))`: `fills = Vec::new()` (element `0x2c8` B), `cancel_spot_orders_for_user({ user, asset: Some(asset), reason, flag, &mut st[+0x4648], &mut st[+0x4858], st, &mut fills })` (`0x50d7ca0`), then `finish_spot(fills, st)` (`0x593be40`).
- `None`: collect the `+0x50` value of every clearinghouse (Vec at `+0x1330`, stride `0x510`) into a `Vec<usize>` (exact `malloc`, copy loop unrolled by 4), run the perp-dex case with `asset: None` for each value, free the list, then the spot case with `asset: None`.

Both cancel calls land on functions already registered under those names (RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches), with the argument layout that packet uses: `asset` at `+0`, three pointers, `&mut fills` at `+0x28`, `user` at `+0x30`, `flag` at `+0x44`, `reason` at `+0x45`.

## Source shape that decides the bytes (inferences backed by controls)

- The target parameter is `Option<Asset>`: the switch tests tag 0, then tag 2, and falls through to `Spot`. A plain three-variant enum with the same tags (`--cfg plain_target`) makes `All` the fall-through (1,296 B, not qualified).
- The per-dex body of the `None` loop is its own function, inlined, with its own terminate block. Written inline in the loop (`--cfg loop_inline`) one terminate block and one jump differ (1,286 B, not qualified).
- The cancel argument struct declares `user` first: the stores follow declaration order while the layout puts it at `+0x30`.
- `state` is `&mut`, so the perp-dex Vec pointer is reloaded in every loop iteration; the argument struct reaches the state through a field at offset 0.

## Limits and unknowns

- All type and field names are stand-ins. The meaning of `reason` and `flag`, of the clearinghouse `+0x50` value (used as the dex index) and of the two spot-side pointers is not identified. The bodies of both cancel functions and both finish functions in the probe are stand-ins and are not credited.
- The probe is the crate of RE-007-node115-dex-registry-cancel-assets plus `ucancel.rs` (and the extra state and clearinghouse fields it needs).
- The callees `0x593b2f0` and `0x593be40` remain uncompared.
