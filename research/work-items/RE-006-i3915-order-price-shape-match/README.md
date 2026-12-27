# RE-006 (#3915): node #115 orderbook OrderPriceShape twins (`0x5a21510`, `0x5a21ed0`) exact rebuild

Clean-room offline Rust 1.95.0 (`#![forbid(unsafe_code)]`, zero external crate dependencies) reconstruction of the two `OrderPriceShape_12_step_limit_price_shaper` twins in Linux x86-64 `hl-node` #115:

- **`0x5a21510..0x5a21ed0`** (2,496 B, 527 instructions, caller `0x5569000` — `Exchange<0>` with `clearinghouses` at `+0x7c0`, `perp_dexs` at `+0x3ac0`)
- **`0x5a21ed0..0x5a22890`** (2,496 B, 527 instructions, caller `0x5568a80` — `Exchange<0xb70>` with `clearinghouses` at `+0x1330`, `perp_dexs` at `+0x4630`)

Both twins compile offline with `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu -Copt-level=3 -Crelocation-model=pic -Coverflow-checks=yes -Clto=thin`) to **exact 2,496 B FDE extent**, **0 non-relocation byte differences** across all 2,256 × 2 = 4,512 non-relocation bytes (**4,556 / 4,992 B raw-equal**), **60 / 60 bound relocations per twin** (all 28 `.rodata` float/SIMD constants, both 20-byte system-user constants, and both 43-byte `Result::unwrap()` panic strings verified bit-for-bit against `#115`), and **`tools/unwind_compare_115.py` = `equal`** (`27b8afcd30050333`, 84 B FDE, 49 B 7-site LSDA) on both twins.

## Metadata

- **Component ID**: `orderbook` (tracking issue `#3915`, task RE-006; direct callers `0x5569000` and `0x5568a80` are registered in `RE-006-node115-orderbook-perp-rest-match`, and semantic evaluation is in `RE-006-order-price-shape-115`)
- **Target release and full SHA-256**: Linux x86-64 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Reference commit**: `e42381bf54da7f1dee065a0ac32375fc3842c49e`
- **Claim status**:
  - **Observation**: exact extent (2,496 B × 2 = 4,992 B), 0 non-relocation byte differences, 4,556 / 4,992 raw-equal bytes, all 60 relocation offsets/kinds/addends and `#115` destinations per twin, exact `.rodata` constant and panic-string bytes, equal `.eh_frame` CFA program and 7-site LSDA (`27b8afcd30050333`) via `tools/unwind_compare_115.py`.
  - **Inference**: descriptive Rust type, field, variant, and helper names (`PriceReq`, `PriceMove`, `Trailing`, `Terms`, `Exchange<P>`, `BookErr`, `L1Err`, `ref_lookup`, `tick_step`, `second_lookup`, etc.).
  - **Gate status**: no progress gate is flipped (`orderbook.gates.identity` remains `false`).
- **Scope**:
  - **Included**: complete `.eh_frame` FDEs `0x5a21510..0x5a21ed0` (2,496 B) and `0x5a21ed0..0x5a22890` (2,496 B), totaling **4,992 B**.
  - **Excluded**: the third monomorphization `0x2d3a160..0x2d3ab3b` (2,523 B, different register allocation), all callers (`0x5569000`, `0x5568a80`), and the bodies of all external/stand-in callees.

## Result Summary

| Window | VA Range | Bytes | Raw Equal | Relocs (masked B) | Non-Reloc Diffs | Unwind (`unwind_compare_115`) | Exchange Layout |
|---|---|---:|---:|---:|---:|---|---|
| `node115-i3915-order-price-shape-5a21510` | `0x5a21510..0x5a21ed0` | 2,496 | 2,278 | 60 (240 B) | 0 | `equal` (`27b8afcd30050333`, FDE 84 B, LSDA 49 B) | `Exchange<0>` (`+0x7c0` / `+0x3ac0`) |
| `node115-i3915-order-price-shape-5a21ed0` | `0x5a21ed0..0x5a22890` | 2,496 | 2,278 | 60 (240 B) | 0 | `equal` (`27b8afcd30050333`, FDE 84 B, LSDA 49 B) | `Exchange<0xb70>` (`+0x1330` / `+0x4630`) |
| **Total** | — | **4,992** | **4,556** | **120 (480 B)** | **0** | **2 / 2 `equal`** | — |

Two independent clean offline builds in separate temporary directories produce byte-identical `bodies.bin` (`9292ce76829f1cf091721825d4214bfcc881180df0be6fa2ae6acb740ccff6ca`) and identical `records.json`.

## Recovered Logic & Exact Structural Findings

Both twins instantiate the same generic `shape_impl<const P: usize>(req: PriceReq, user: User, state: &Exchange<P>) -> Result<Trailing, L1Err>` and differ only by the 8 field-displacement bytes caused by the `+0xb70` shift in `Exchange` (`+0x7c0 -> +0x1330`, `+0x3ac0 -> +0x4630`, `+0x4220 -> +0x4d90`, `+0x4228 -> +0x4d98`, `+0x4294 -> +0x4e04`) plus the two monomorphized direct-call targets (`ref_lookup` `0x5aed270`/`0x5aed4a0`, `second_lookup` `0x5aed180`/`0x5aed090`).

1. **User block & DEX lookup**: rejects blocked users (`0x19c`), resolves `pdi = asset / 10_000`, indexes `state.clearinghouses.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()`, calls `ref_lookup(...)?`, checks `state.perp_dexs.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()`, and reads `mark = ch.oracle_pxs[asset % 10_000].mark_px`.
2. **Reference & stop selection**: `raw_ref = opt_ref.unwrap_or(mark)`; takes `mark` (and `stop_px = Some(mark)`) when `mark == raw_ref || ((mark < raw_ref) ^ (side == Side::Ask))`.
3. **Reference move & 1.1 / 0.9 tick-grid limit**: handles `PriceMove::Amount(d)` (Ask saturating sub, Bid checked add -> `0xde` on zero/overflow) and `PriceMove::Bps(bps)` (`((bps as f64) / (±100_000.0) + 1.0) * base`, rounded via `round()`, clamped to `[1, 2^64]`). Applies `1.1` (Bid) / `0.9` (Ask), calls `tick_step`, computes `q = pre_grid / tick` (`q.saturating_add(1)` on Ask), and snaps `price = q.saturating_mul(tick).max(1)`.
4. **Notional checks (`check_notional`)**: enforces `max(mark, price, moved_ref) * sz <= u64::MAX / 10` (`0x6d`) and `price * sz <= min(0x7fff_ffff_ffff_fffe, available_notional(...))` (`0x6c` with `(avail as f64) / 1_000_000.0`).
5. **Minimum-notional gate (`0xc8`)**: scopes `second_lookup` (32-byte `BookTop`) and `skip_min_notional`; when not skipped, selects `chosen` against `q0`/`q1` and rejects products overflowing, exceeding `0x7fff_ffff_ffff_fffe`, or `<= 9_999_999` for users other than `[0xff; 20]` / `[0xee; 20]` via `BookErr::MinTradeNtl(10.0).into_l1_err(asset)`.
6. **Time / activation gate (`0x78`) & price-band ratio test (`0x63`)**: checks `cur_date < state.min_date` and `cur_now < state.limit_time` using `before_activation(cur_now, state.last_alert)` (`+5_000` saturating), then enforces `p > |r| || (r > 0 && 1.0 > p && (1.0 / (1.0 - p) - 1.0) >= r)` unless `band_exempt(&user)`.
7. **Accepted `Trailing` record**: calls `make_stamp(state.date)` and returns `Ok(Trailing { ... })`.

## Explicit Stand-Ins, Build Devices, and Limitations

- **Stand-in types and callees** (`harness/stubs.rs`, `harness/shape.rs`): `Clearinghouse`, `PerpDex`, `Exchange<P>`, `BookErr`, `L1Err` (418-variant 16-byte-aligned stand-in), and opaque `#[inline(never)]` callees (`user_blocked`, `available_notional`, `skip_min_notional`, `band_exempt`, `make_stamp`, `ref_lookup`, `tick_step`, `second_lookup`). Their bodies are not reconstructed here; relocation slots targeting them are bound by role and verified against `#115`'s exact GOT/direct-call target addresses.
- **Documented safe Rust build devices** (both `#![forbid(unsafe_code)]`, zero `-Z` flags, zero inline asm):
  1. `core::hint::cold_path()` on the HIP-3 perp-dex range (`10_000..=99_899_999`) inside `BookErr::into_l1_err` places the `+100_000` adjustment in the cold tail (`+0x919`), matching `#115`'s block layout.
  2. Initializing `let mut err = L1Err::MinNotional(self, 0);` and writing the wire-asset field via `if let L1Err::MinNotional(_, ref mut a) = err { *a = w; }` inside cross-crate `BookErr::into_l1_err` preserves `#115`'s post-ThinLTO store order (`+0x18`, `+0x20`, `+0x10`, `+0x14`) at `+0x8a7..+0x8c5`.
- **Static analysis only**: `artifacts/node/115/hl-node` is read strictly as bytes and never executed. The compiled probe is linked only with `-Clinker=true` to emit post-ThinLTO relocatable `.rcgu.o` objects and is never executed.

## Negative & Corruption Controls

Verified by `verify.py --rebuild --controls` (`offline.log`):

- **4,512 / 4,512 exhaustive single-byte non-relocation flips** rejected (`2,256 × 2`, every non-relocation byte across both twins).
- **480 / 480 relocation bytes** verified inside the 60 × 2 relocation fields; dropped, shifted, widened, and duplicate relocations all rejected.
- **Cross-twin body swap** (`0x5a21510` body vs `0x5a21ed0` target and vice versa) rejected.
- **Extent shifts** (`start+1`, `end-1`, `end+1`) rejected by both FDE and length checks.
- **Relocation binding controls**: mutating `.rodata` constant `1.1` (`+0x3ba`), `SYS_FF` (`+0x82f`), the 43-byte `Result::unwrap()` string (`+0x92e`), or direct-call destinations (`ref_lookup`, `second_lookup`) all rejected.
- **Unwind corruption controls**: mutating `record` digest, `result`, `fde_bytes`, or `lsda_bytes` rejected by `tools/unwind_registry.py`.
- **Node input integrity controls**: git-LFS pointer stub and wrong-SHA-256 blob both rejected before comparison.
- **Compiled source-mutation controls (2 / 2 rejected)**:
  1. Mutating `Exchange<0xb70>` to `Exchange<0xb78>`: `shape_low` (`0x5a21510`) stays matched while `shape_high` (`0x5a21ed0`) fails comparison.
  2. Mutating min-notional cap `9_999_999` to `9_999_998`: both `shape_low` and `shape_high` fail comparison.

## Commands

Run from the repository root:

```sh
rustfmt +1.95.0 --edition 2021 --check research/work-items/RE-006-i3915-order-price-shape-match/harness/*.rs
python3 -B research/work-items/RE-006-i3915-order-price-shape-match/verify.py --rebuild --controls
(cd research/work-items/RE-006-i3915-order-price-shape-match && shasum -a 256 -c MANIFEST.sha256)
python3 -B tools/run_tests.py tests --only test_order_price_shape_match_115.py
```
