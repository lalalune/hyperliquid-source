# RE-001-node115-funding-rate-44d8590

Clean-room `rustc 1.95.0` (`59807616e 2026-04-14`) reconstruction of first-party `risk` function `FundingTracker::funding_rate(&self, asset: Perp) -> Option<f64>` in `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Target Identity

- **Extent:** `0x44d8590..0x44d8a0f` (`1,151 B`, file offset `0x44d7590`, FDE `#81824` / `0xec2510`, CIE `0xca6ed8`, `0x4c B` FDE, `NO-LSDA`)
- **Target Body SHA-256:** `2b651a6916ff261c355bd21d8d570500161e86e95b81c3917f100e75d5ed8133`
- **Call Sites:** `0` direct `E8` calls; `3` indirect GOT calls (`0x2bdfcdc` in `0x2bdf8f0`, `0x54aa05c` in `0x54a9c70`, `0x54b6a9c` in `0x54b66b0`) via `.rela.dyn` slot `0x64e7898 -> 0x44d8590`

## Recovered Semantics

1. Look up `asset: Perp(usize)` in `self.asset_to_premiums: L1Map<Perp, Vec<f64>>` (at `+0x120`: `Small(VecDeque<(Perp, Vec<f64>)>)` via binary search `0x45562e0` or `Large(BTreeMap<Perp, Vec<f64>>)` selected via `i64::MIN` niche check `neg rax; jno`). Return `None` if absent or `premiums.is_empty()`.
2. Compute `avg_premium = premiums.iter().sum::<f64>() / (premiums.len() as f64)` (initial accumulator `-0.0` per `core::iter::Sum for f64`, 8x unrolled `addsd` loop + scalar tail, `cvtsi2sd` + `divsd`).
3. Look up per-perp overrides in three `IndexMap<Perp, f64, RandomState>` fields (`perp_to_funding_interest_rate` at `+0x90`, default `0.0001`; `perp_to_funding_clamp` at `+0xd8`, default `self.default_clamp` at `+0x140`; `perp_to_funding_multiplier` at `+0x48`, default `1.0`), each using the 0-entry / 1-entry fast paths and delegating multi-entry lookups to `hash_one_perp` (`0x47172c0`) and `IndexMapCore::get_index_of` (`0x3ed2810`) with a shared `panic_bounds_check` block (`z_vendor/indexmap/src/map.rs:762:26`).
4. Compute `clamped_diff = clamp_safe(interest_rate - avg_premium, -clamp, clamp)` (bypassing clamp if either value or bound is non-finite via `to_bits() & 0x7fff_ffff_ffff_ffff > 0x7fef_ffff_ffff_ffff`, ordering bounds with `minsd`/`maxsd`, then calling `f64::clamp` with `core/src/num/f64.rs:1502:9`).
5. Compute `rate = clamp_safe((avg_premium + clamped_diff) * multiplier, -0.04, 0.04)` and return `Some(rate / 8.0)` (hourly funding rate via `* 0.125`).

## Match Summary & Scope Honesty

- **Extent:** `1,151 / 1,151 B` (`+0 B`)
- **Non-Relocation Bytes:** **`1,059 / 1,059 B` (`100.00%`, `relocation_qualified = True`, `non_relocation_difference_offsets = []`)**
- **Relocations:** **`23 / 23` exact** (`7` `R_X86_64_PLT32`, `13` `R_X86_64_PC32`, `3` `R_X86_64_GOTPCREL`)
- **`.rodata` Payloads:** `11 / 11` byte-identical (`-0.0` x2, `0.0001` x2, `[-0.0, -0.0]` cst16, `1.0` x2, `-0.04`, `0.04`, `0.125`, and 48-byte `f64::clamp` panic format template)
- **Unwind Metadata:** `63 / 63 B` raw CFA instructions byte-identical (`38` ops, `0x4c B` FDE, `cfa=rsp+128`), `NO-LSDA` on both target and compiled object
- **Hygiene:** `#![forbid(unsafe_code)]`, `0` external crates, `0` registry sources in `Cargo.lock`, `0` `-C llvm-args`, `0` copied vendor crates; does not edit `research/byte-windows.json` or any pinned file
- **Stand-in Callees:** The three out-of-line helpers (`0x45562e0` `VecDeque::binary_search_by`, `0x47172c0` `SipHasher13` `hash_one`, `0x3ed2810` `IndexMapCore::get_index_of`) remain clean-room stand-in callees in the harness; only `0x44d8590..0x44d8a0f` is claimed.

## Verification

```bash
# Offline witness + negative controls
python3 research/work-items/RE-001-node115-funding-rate-44d8590/verify.py --check --controls

# Live rebuild + controls (with node #115 binary)
HL_NODE_115_BIN=/path/to/hl-node CARGO_BUILD_JOBS=1 \
  python3 research/work-items/RE-001-node115-funding-rate-44d8590/verify.py --rebuild --controls

# Unit tests & manifest
CARGO_BUILD_JOBS=1 cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-funding-rate-44d8590/harness/Cargo.toml
python3 -m unittest tests/test_funding_rate_44d8590_115.py
(cd research/work-items/RE-001-node115-funding-rate-44d8590 && sha256sum -c MANIFEST.sha256)
```
