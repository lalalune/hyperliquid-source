# RE-007 · node #115 dex-registry: per-dex order cancel for a user, all assets or a list of 1..=10 (0x55ac680)

- Component / issue: `dex-registry` (#3920). The owner table (RE-001-node115-function-owners) gives `component:dex-registry` (inlined-location); the unwrap Location names `l1/src/dex_registry/perp_dex.rs`. Its one direct caller is inside `0x55b93f0`.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (static comparison only; the node is never run)
- Toolchain: rustc 1.95.0, cargo release, opt-level 3, overflow checks on, codegen-units 16, ThinLTO, `CARGO_INCREMENTAL=0`, global allocator `tikv-jemallocator` 0.6.1 (the only dependency)

## Result

One previously uncompared `.eh_frame` FDE matches outside its relocation fields (`verify.py` output in `offline.log`):

| FDE | Bytes | Raw equal / relocation B | Window id |
|---|---:|---:|---|
| `0x55ac680..0x55aca11` | 913 | 844 / 80 | `node115-fp-dexreg-cancel-assets-55ac680` |

For every byte outside a relocation field, `verify.py` flips it and checks that the comparison then fails (833 single-byte changes rejected).
The 20 relocation fields are filled by the linker. Their #115 values are decoded from the target and listed in `records.json` (`operands`); they are not compiled.

## What the function does (observations)

Signature shape: `(out: *mut Result<(), L1Error>, st: &State, user: &[u8; 20], dex: usize, assets: Option<Vec<u32>> by pointer)`.

- `Some(v)` with `v.len() > 10`: free the buffer, `Err(0x158)`.
- `None`: `st.perp_dexes.get(dex).ok_or(0x156).unwrap()` (Vec at `+0x4630`, stride `0x200`, drop copy `0x42320d0`), `fills = Vec::new()` (element `0x2b8` B), then `cancel_perp_orders_for_user(args)` with `args = { asset: None, books: pd, extra_a: &pd.tracker (+0x188), extra_b: st, extra_c: &mut fills, user, flag1: true, flag2: 0x10 }`; the call target is `0x50d7f20`, registered as `Books::cancel_perp_orders_for_user` with this argument layout (RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches). Then `finish(fills, dex, st)` (`0x593b2f0`, the same callee as in RE-007-node115-dex-registry-tracker-apply) and `Ok(())`.
- `Some(v)` with `v.len() == 0`: `Err(0x158)` and free the buffer.
- Otherwise `v.into_iter().map(|a| key(st, &dex, a)).collect::<Result<BTreeSet<u64>, L1Error>>()?` (`0x50f9920`, an `iter::try_process` instance), then for each key `sweep(st, user, 0, key, 0x10, true)` (`0x54dd4f0`), dropping the set iterator through `BTreeMap::IntoIter::dying_next` (`0x51e1590`), and `Ok(())`.

## Source shape that decides the bytes (inferences backed by controls)

- The `> 10` test is a guard on the `Option` before the `match` (`assets.as_ref().is_some_and(|v| v.len() > 10)`), which yields `cmp 0xb; jb` with the error path falling through. The same test inside the `Some` arm (`--cfg len_in_arm`) gives `cmp 0xa; jbe` (equal length, 2 B differ, not qualified); forms with `<= 10`, `< 11`, `match` ranges and guards inside the arm move the error block to the end of the function (421 B differ).
- The empty test is on the `vec::IntoIter` after `into_iter()`. With both tests on the `Vec`, LLVM merges them into one range check.
- `cancel_assets` is private with a single caller, so LLVM does not return the `sret` pointer in `rax` and the empty path tail-calls `_rjem_sdallocx`.
- `cancel_perp_orders_for_user` may unwind, which adds the pad that drops `fills` (`--cfg cancel_nounwind`: 897 B, not qualified).
- With the system allocator (`--cfg sys_alloc`) the frees are calls to `free` instead of `sdallocx` with a size (897 B, not qualified).
- The stand-in crate is the probe of RE-007-node115-dex-registry-tracker-apply plus `cancel.rs`; its `L1Error`, `Fill` and lookup helpers are reused unchanged.

## Limits and unknowns

- All type and field names are stand-ins. What the map closure `key`, `sweep` (`0x54dd4f0`) and the flag values `0x10` / `true` mean is not identified. The bodies of `cancel_perp_orders_for_user`, `key`, `sweep` and `finish` in the probe are stand-ins and are not credited.
- The callees `0x50f9920`, `0x54dd4f0` and `0x593b2f0` remain uncompared.
