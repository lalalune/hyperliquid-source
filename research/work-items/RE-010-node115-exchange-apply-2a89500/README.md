# RE-010 #3919: exchange lending/spot apply twins (`0x2a89500`, `0x55a07e0`, `0x55a12e0`)

- Component ID: `exchange` (`#3919`)
- Target release and full SHA-256: Linux x86-64 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `e42381bf54da7f1dee065a0ac32375fc3842c49e`
- Claim status: observation (exact 2,816 B extent, 0 fixed-byte differences outside 44 relocation fields, exact unwind/LSDA parity across all 3 twins; function/type names and stand-in callee bodies are inferred)
- Scope included and excluded:
  - Included: complete `.text` FDEs `0x2a89500..0x2a8a000` (`AuxNoop`, copy 1), `0x55a07e0..0x55a12e0` (`AuxNoop`, copy 2), and `0x55a12e0..0x55a1de0` (`AuxRecording`), totaling `3 × 2,816 B = 8,448 B` (`7,920 / 7,920` fixed non-relocation bytes equal, `132 / 132` relocation fields verified, `3 / 3` unwind records equal).
  - Excluded: `0x38d9ee0` (also `2,816 B`, unwind digest `09040538e6f3310d`) is an unrelated `assets` (`#3908`, `l1/src/spot_meta.rs:1206`) function and is explicitly excluded from this `exchange` packet. Stand-in callee bodies and the `exchange.gates.identity` gate are excluded (`exchange.gates.identity` remains `false`).

## Reproduce

Requires offline `rustc 1.95.0 (59807616e 2026-04-14)` with target `x86_64-unknown-linux-gnu` and Python 3.9+ standard library only (zero third-party Python packages, zero Cargo registry crates). Captured binaries are only read; nothing built is linked or executed.

```sh
d=research/work-items/RE-010-node115-exchange-apply-2a89500
# 1. Offline replay against artifacts/node/115/hl-node (no build)
python3 -B "$d/verify.py"
# 2. Two-build deterministic offline rebuild + exhaustive corruption & source-mutation controls
python3 -B "$d/verify.py" --rebuild --controls
# 3. Formatting, manifest checksums, and offline unit tests
rustfmt +1.95.0 --edition 2021 --check "$d/harness/src/main.rs" "$d/harness/deps_l1/src/lib.rs" "$d/harness/deps_l1/src/l1_map.rs"
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -B tools/run_tests.py tests --only test_exchange_apply_2a89500_115.py
```

Key artifact digests:
- `bodies.bin` (`5,632 B`, `2 × 2,816 B`: offset `0` = `apply::<AuxNoop>`, offset `2816` = `apply::<AuxRecording>`): `92f179a599037662351145279483141bf8d04f6974ec017ae784555aa93b3cca`
- `records.json`: `c1ba472e536d4a2f7bc4de5407904adb43a692836ee971a69de2112372154bab`

## Evidence

### Target windows, extents, unwind parity, and inbound callers

All coordinates are virtual addresses (VAs) in `artifacts/node/115/hl-node` `.text`, bounded by complete `.eh_frame` FDEs. All 6 inbound callers are already matched and registered under `exchange` (`RE-010-node115-exchange-backstop-withdraw-2a890d0` and `RE-010-node115-exchange-health-check`), where `0x2a89500`, `0x55a07e0`, and `0x55a12e0` were previously modelled as stand-in `store`/`apply` callees:

| Window VA | Bytes | Variant (`State<A>`) | Raw equal | Fixed outside 44 fields | Unwind (`unwind_compare_115`) | Verified inbound callers |
| --- | ---: | --- | ---: | ---: | --- | --- |
| `0x2a89500..0x2a8a000` | 2,816 | `AuxNoop` (`chain +0xb9a`, `aux +0xb9b`) | 2,648 / 2,816 | 2,640 / 2,640 | `equal` (`8868fcfbdd7d46df`, FDE 84 B, LSDA 89 B / 13 sites) | `0x2a890d0+0x14a`, `0x2a892f0+0x144` |
| `0x55a07e0..0x55a12e0` | 2,816 | `AuxNoop` (`chain +0xb9a`, `aux +0xb9b`) | 2,661 / 2,816 | 2,640 / 2,640 | `equal` (`8868fcfbdd7d46df`, FDE 84 B, LSDA 89 B / 13 sites) | `0x55a01a0+0x14a`, `0x55a03c0+0x144` |
| `0x55a12e0..0x55a1de0` | 2,816 | `AuxRecording` (`aux +0x7c0`, `chain +0x170a`) | 2,662 / 2,816 | 2,640 / 2,640 | `equal` (`8868fcfbdd7d46df`, FDE 84 B, LSDA 89 B / 13 sites) | `0x559ff80+0x14a`, `0x55a05d0+0x144` |

### Behavioral and layout observations

- **Signature & frame**: `(state: &mut State<A>, user: User, token: u64, op: Op, plan: Plan, report: bool)` with `rsp` frame `0x198` bytes. `User` is 20 bytes passed by value.
- **Price lookup (`px`)**: when `token == 0`, `px = 0`; otherwise looks up `token` in `state.base.px_map` (`+0x318`, `L1Map<u64, u64>`), falling back to `SpotMeta::usdc_wei_per_base_sz` (`0x3c49360`).
- **Spot hold and delta**: if `plan.pays`, calls `SpotClearinghouse::try_add_hold` (`0x3bf4b00`) and returns early on `false` (dropping `plan.update`); otherwise applies spot delta (`0x3bfa910`) with `is_debit = pays`.
- **Pool update**: `BolePool::apply_update` destructures `Update { token, user, state, reserve }`, inserts `(token, reserve)` into `reserves` (`+0x6c8`, `0x3ce15b0`) and `(user, state)` into `users_map` (`+0x6f8`, `0x3ce3400`), returning `old_user_state: Option<UserState>`.
- **Discarded lookups before `report` check**: probes `old_user_state.as_ref().and_then(|u| u.balance(token))` and `reserves.get(token).map(|r| r.yearly_borrow_rate_f64())` (`0x36a0d80`), then returns early if `!report`.
- **Ledger event reporting**: extracts pre- and post-update basis on `op.leg()` (`Supply|Repay => 0`, `Borrow|Withdraw => 1`), computes `delta = prev.abs_diff(cur)` and `interest = amount.saturating_sub(delta)`, converts `amount` and `interest` via `SpotMeta::wei_to_float` (indexing the 256-entry `POW10` table at `0x7cab68`, panicking at `l1/src/spot_meta.rs:119:33` on out-of-range token), computes `tx_hash` (`0x421dc00` when `context` is `Some`, else `[0u8; 32]`), formats token display name (`0x421b2e0`), and records 176-byte `Event::V24 { token, op, amount, interest }` via `AuxLog::record_ledger_event` (`0x3fbb2a0` for `AuxNoop`, `0x51fb310` for `AuxRecording`).
- **Why `0x55a12e0` differs from `0x2a89500`/`0x55a07e0` by only 4 fixed bytes**: in `#[repr(Rust)] struct State<A> { base, pad, chain, aux }`, Rust's field-reordering places 8-byte-aligned `AuxRecording` (`0xb70 B`) at `+0x7c0` and pushes `chain` to `+0x170a`, whereas 1-byte-aligned `AuxNoop` leaves `chain` at `+0xb9a` and `aux` at `+0xb9b`.

Analysis is complete across all 2,816 bytes and all 44 relocation fields of all three twins.

## Implementation and comparison

- **Independent Rust source**: `harness/` is an offline zero-registry-dependency Cargo workspace (`harness/Cargo.lock` has 0 `registry+` lines) with `#![forbid(unsafe_code)]` on both first-party crates (`exchange_apply_2a89500` and `deps_l1`). Allocator ABI stubs reuse the repo's pinned `RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs`.
- **Compiler & build options**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--target x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `[profile.release.package.deps_l1] codegen-units = 256`, `-C save-temps`, `-C linker=true`, `--remap-path-prefix` removing all host directory paths (`0` host path leaks in built objects).
- **Two-build determinism**: `verify.py --rebuild` runs `build.sh` twice into separate clean temp directories with empty `CARGO_HOME` and verifies identical `bodies.bin` (`92f179a599037662351145279483141bf8d04f6974ec017ae784555aa93b3cca`), identical `records.json`, and identical unwind records.
- **Relocation & referent closure (`44` fields per twin, `132` total)**:
  - **5 `.rodata` constants — 100% byte-equal**: `POW10` (`0x7cab68`, `2,048 B`) and four `16 B` XMM `v2f64` constants (`0x456790`, `0x454dc0`, `0x452030`, `0x452040`).
  - **14 compiled callee instances — 100% equal outside their own relocations**: `handle_alloc_error` (`0x141e251`, 19 B), `unwrap_failed` (`0x1680c10`, 25 B), `panic_in_cleanup` (`0x1680cab`, 20 B), `BTree::NodeRef::search_tree<u64, Balance>` (`0x35bd800`, 146 B), `BTree::NodeRef::search_tree<u64, Reserve>` (`0x35bf460`, 146 B), `VecDeque::binary_search_by` for `(u64, u64)` (`0x45547e0`, 289 B), `(u64, Reserve)` (`0x4556410`, 308 B), `(u64, Balance)` (`0x455b7b0`, 284 B), and all 6 CGU copies of `drop_in_place` for `UserState` (`0x2ab5ee0`/`0x5636db0`, 171 B), `Update` (`0x2ab7a90`/`0x5637a30`, 187 B), and `Option<UserState>` (`0x2ac02a0`/`0x563e320`, 187 B).
  - **1 panic `Location`**: `0x64768d8` is first-party `l1/src/spot_meta.rs:119:33` in node #115 and `deps_l1/src/lib.rs:109:56` in the clean-room build.
  - **8 stand-in callees (interfaces modelled only)**: `try_add_hold` (`0x3bf4b00`), `apply_delta` (`0x3bfa910`), `usdc_wei_per_base_sz` (`0x3c49360`), `yearly_borrow_rate_f64` (`0x36a0d80`), `Users::get` (`0x369a210`), `l1_tx_hash` (`0x421dc00`), `token_display_name` (`0x421b2e0`), and `record_ledger_event` (`0x3fbb2a0` / `0x51fb310`).
  - **Other non-equal helpers / ABI stubs**: `L1Map::insert` (`0x3ce15b0` 353 B vs compiled 425 B; `0x3ce3400` 606 B vs compiled 809 B; simplified without Small-to-Large migration), `BTreeMap::IntoIter::dying_next` (`0x2444fa0`/`0x51e06d0` 938 B vs compiled 958 B), `deps_l1`-side `drop_in_place<UserState>` (`0x36dc2d0` 171 B vs compiled 43 B), jemalloc ABI stubs (`_rjem_je_malloc` `0x6355830`, `_rjem_je_sdallocx` `0x635de30`), and `_Unwind_Resume` (`0x63f0a50`).
  - **Build devices (explicitly disclosed)**: `deps_l1` compiled with `codegen-units = 256` alongside `tree_keep::keep_search_trees` and `main()` anchor closures so ThinLTO keeps `search_tree` and `dying_next` out-of-line as in node #115 while inlining `px_map.get`.
- **Negative and corruption controls (`7,969` rejections in `offline.log`)**:
  - `7,920` exhaustive single-byte flips (every non-relocation byte of all 3 twins).
  - `47` structural, relocation-drop/shift/target-swap, cross-twin (`AuxNoop` vs `AuxRecording`) body swap, `.rodata` constant corruption, unwind CFA/LSDA/digest/FDE-size corruption, and LFS-pointer/wrong-SHA target controls.
  - `2` offline compiled Rust source-mutation controls (`AuxRecording` word count `0xb70 -> 0xb78` and `POW10` multiplier `10.0 -> 10.1`), both cleanly rejected.

## Results and limitations

- **Measured metrics**: `3 / 3` twins matched (`8,448 / 8,448 B` complete FDE extents; `7,920 / 7,920` fixed non-relocation bytes equal; `7,971 / 8,448` raw bytes equal across the unlinked bodies; `132 / 132` relocation fields verified; `3 / 3` unwind records `equal` with `84 B` FDE + `89 B` LSDA; `6 / 6` inbound callers verified; `7,969 / 7,969` corruption controls rejected).
- **Limitations**: The 8 stand-in callees and simplified `L1Map::insert` are interface models only, so this packet does not establish linked whole-module equivalence and requests no progress gate (`exchange.gates.identity` stays `false`).
- **Concrete next question**: Can the direct PLT32 stand-in callees of this function — `apply_delta` (`0x3bfa910`) and `l1_tx_hash` (`0x421dc00`) — be reconstructed with the same clean-room `SpotClearinghouse` and `Context` types?
