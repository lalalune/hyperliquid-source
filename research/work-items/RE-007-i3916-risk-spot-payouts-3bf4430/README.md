# RE-007 #3916: SpotClearinghouse outcome payout collector (`0x3bf4430`)

- Component: `risk` (task `RE-007`, Part of `#3916`).
- Target: Linux x86-64 `hl-node` `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read-only; never executed).
- Scope: complete `.text` FDE `0x3bf4430..0x3bf48df` (`1,199 B`), previously unregistered (`none` in `research/work-items/RE-001-node115-risk-binary-inventory/open.tsv`, `no verdict` in `unwind.tsv`).
- Result: **1,127 / 1,127 non-relocation bytes equal (`0` diffs)**, **1,137 / 1,199 raw-equal**, **18 / 18 unlinked `00000000` RELA slots** (`72 B`) statically verified against node `#115`, and `.eh_frame`/LSDA unwind **`equal`** (`f3ea1d22d726864f`, FDE `84 B`, LSDA `45 B`, `6` call-site entries). No gate change.

## Observed Behavior (`0x3bf4430..0x3bf48df`)

1. Looks up the outcome key in `SpotClearinghouse.outcomes` (`IndexMap<u64, OutcomeInfo>` at `+0x130`, `0x78`-byte buckets, `quote_token` at `+0x30`); returns `Err(0x18)` on miss.
2. Looks up both `info.quote_token` and the argument `token` in `SpotClearinghouse.tokens` (`IndexMap<u64, TokenInfo>` at `+0xe8`, `0xa0`-byte buckets, token ID at `+0x18`); returns `Err(0x04)` on miss.
3. Constructs two 20-byte `0x32` system addresses (`sys1`, `sys2`) from `tok1.to_be_bytes()` and `tok2.to_be_bytes()` and collects per-user payout pairs in parallel over `SpotClearinghouse.users` (`+0x370`) via `L1Map::from_par_iter` (`0x3c6ddd0`).
4. Sums the second `u64` of every payout entry using checked addition with `overflow_event(0, Location("l1/src/qtys/mod.rs", 835, 1))` (`0x4524e40` via GOT `0x64e4ea8`) and saturating fallback.
5. Calls the covering guard (`0x3bf4950`) with `sys2` by value, `tok2`, and `total`; drops the map on `Err` or returns `Ok(payouts)`.

## Relocation Audit (`18` unlinked `00000000` fields, `72 B`)

- `11` `target_filled_text_callee` (`R_X86_64_PLT32`, addend `-4`): `0x47172c0` x3 (`IndexMap::hash`), `0x3ed2b10` (`IndexMapCore<u64, OutcomeInfo>::get_index_of`), `0x3ed2280` x2 (`IndexMapCore<u64, TokenInfo>::get_index_of`), `0x3c6ddd0` (`L1Map::from_par_iter`), `0x37c2ef0` (`btree_map::Iter::next`), `0x3bf4950` (`check_available_wei`), `0x392e6b0` (`drop_in_place<BTreeMap>`), `0x3cef2f0` (`drop_in_place<L1Map>`).
- `4` `target_filled_got_relative` (`R_X86_64_GOTPCREL`, addend `-4`): `0x64e4ea8 -> 0x4524e40` (`overflow_event`), `0x64df4a0 -> 0x635de30` (`_rjem_sdallocx`), `0x64df620 -> 0x1680cbf` (`panic_bounds_check`), `0x64df4c0 -> 0x1680cab` (`panic_in_cleanup`).
- `2` `content_verified_location` (`R_X86_64_PC32`, addend `-4`): `0x646e978` (`l1/src/qtys/mod.rs:835:1`) and `0x6493b30` (`/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs:762:26`).
- `1` `predicted_dynamic_plt` (`R_X86_64_PLT32`, addend `-4`): `0x63f0a50` (`_Unwind_Resume`).

## Coverage Impact (base `289d42bee`)

- `research/catalogue/byte-coverage.json` `components.risk`: `958 -> 959` windows (`1,001,060 -> 1,002,259 B`, `+1,199 B`; equal non-relocation bytes `999,921 -> 1,001,048 B`, `+1,127 B`).
- `totals.node115`: `134,537 -> 134,538` windows (`79,053,188 -> 79,054,387 B`).
- `RE-001-node115-risk-binary-inventory/open.tsv`: closes `1` of `45` open functions (`0x3bf4430`, `1,199 B`) and its `unwind.tsv` row (`no verdict -> equal`).
- `research/progress.json`: unchanged (`No gate change.`).

## Build Provenance and Reproduce

Clean-room MIT Rust (`main.rs`, `support/lib.rs`, `heap.rs`) compiled offline (`--offline --locked`) with stock `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=8`, dependency `codegen-units=256`, zero custom LLVM flags) against unmodified repo-vendored crates (`indexmap 2.7.1`, `hashbrown 0.15.2`, `equivalent 1.0.3`, `rayon 1.10.0`, `rayon-core 1.12.1`, `either 1.19.0`, `crossbeam-deque 0.8.8`, `crossbeam-epoch 0.9.21`, `crossbeam-utils 0.8.23`). Dual clean builds produce identical machine code (`pass A == pass B == f8f786f8c09284ed34c4acc62cc3c247d4f0e54325e441a841788b7aa585d667`).

```sh
(cd research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/verify.py --rebuild --check --self-test
python3 -B research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/register.py --check
python3 -B -m unittest -v tests/test_risk_spot_payouts_3bf4430_115.py
```

## Limitations

Callees (`0x47172c0`, `0x3ed2b10`, `0x3ed2280`, `0x3c6ddd0`, `0x37c2ef0`, `0x3bf4950`, `0x392e6b0`, `0x3cef2f0`, `0x4524e40`) are separate functions whose bodies are outside this window; local call boundaries and `other_entry` provide call-graph context only. Type, field, and function names are descriptive inferences.
