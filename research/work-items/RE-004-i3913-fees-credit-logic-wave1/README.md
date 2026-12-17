# RE-004: Node #115 `fees` `FeeTracker` Credit Logic Rebuild (Wave 1)

- **Component ID**: `fees` (Issue #3913 — Fees and volume)
- **Target release / artifact**: Linux x86-64 node #115, `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Claim status**:
  - **Observation**: Exact `.text` FDE bounds (`0x3c1a250..0x3c1a3eb` 411 B and `0x3c1a3f0..0x3c1a50b` 283 B), target body SHA-256 digests, and relocation-masked byte comparison against `artifacts/node/115/hl-node`.
  - **Inference**: Method and field names (`FeeTracker::credit_fee_secondary`, `FeeTracker::credit_fee_extra`, `StoredUserState`, `TokenFeeState`, `Ntl::sat_add_assign`, `L1Map`) reconstructed from `#115` `RE-004-node115-fees-closure/records.json` and `fees-credit-distribution-115`.
  - **Unresolved**: Exact relocation target placement (PC32/PLT32/GOTPCREL call/location targets remain explicitly listed as 20 relocations totaling 80 masked bytes) and the remaining unmatched `FeeTracker` business FDEs in `fees`.
- **Scope included**: Clean-room `#![forbid(unsafe_code)]` Rust rebuild and relocation-qualified comparison of two unmatched first-party `FeeTracker` credit methods (`694 B` total).
- **Scope excluded**: Full `fees` component identity gate (`identity` remains `false`); relocation placement to raw-equal; outer fee distribution (`0x3c1ae50`) and caller scaling (`0x3c10000`) FDEs.

## Reproduce

- **Working directory**: repository root
- **Platform**: Linux x86-64
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -p fees_credit -- --emit=obj -C relocation-model=pie` (workspace profile: `opt-level = 3`, `overflow-checks = true`, `codegen-units = 1`, `lto = false`), Python 3
- **Side effects**: Offline read-only access to `artifacts/node/115/hl-node` and `work/index/node-115-fde.tsv`; temporary build outputs written only under ignored `work/i3913/` when `--write`/`--double-build`/`--stage-check` is passed. Zero execution of captured binaries.

```bash
make fde-index
(cd research/work-items/RE-004-i3913-fees-credit-logic-wave1 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-004-i3913-fees-credit-logic-wave1/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v tests/test_fees_i3913_credit_logic_wave1_115.py
```

Full clean-room double-build reproducibility check (requires locked crates cached in `CARGO_HOME`):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-004-i3913-fees-credit-logic-wave1/verify.py --double-build --self-test --stage-check
```

## Evidence

- **Coordinate system**: ELF virtual addresses in `.text` validated against `work/index/node-115-fde.tsv` (`.eh_frame` FDE start/end bounds).
- **Target FDEs**:
  1. `0x3c1a250..0x3c1a3eb` (`411 B`, target SHA-256 `e97595f8962805c456b22e47be682ab367ffa4c0074d086eb04d3b0963b53f89`) — `FeeTracker::credit_fee_secondary`: returns early when `fee == 0`, otherwise saturating-adds `fee` into `user_states[user].token_states[token].credit` and `secondary_credits[user][token]`, reporting overflow via `bug_log(false, Location::caller())`.
  2. `0x3c1a3f0..0x3c1a50b` (`283 B`, target SHA-256 `4463ce58001f52c4ec141b4000e279717d4a59510e91635dda112aca6f9db72d`) — `FeeTracker::credit_fee_extra`: unconditionally inserts/updates `user_states[user].token_states[token].extra_credit` via `sat_add_assign(fee)`.
- **Committed raw artifacts**: [`bodies.bin`](bodies.bin) (SHA-256 `6108b0a349fb2939dc774c811fa1777415a3e3c86ecfd06ddcf2c7456c8d0c93`), [`records.json`](records.json), [`verify.py`](verify.py), and [`harness/`](harness/).

## Implementation and comparison

- **Independent Rust source**: [`harness/fees_credit/src/lib.rs`](harness/fees_credit/src/lib.rs) and [`harness/credit_stubs/src/lib.rs`](harness/credit_stubs/src/lib.rs) (`#![forbid(unsafe_code)]`, pinned [`harness/Cargo.lock`](harness/Cargo.lock)). Production semantics are also mirrored in `src/node115-fees/src/credit.rs` (`FeeCreditLedger::credit` and `FeeCreditLedger::extra_credit`).
- **Comparison mask**: Strictly the compiler-emitted `.rela.text.*` relocation entries (20 entries total: 13 in `credit_fee_secondary`, 7 in `credit_fee_extra`; 80 relocation bytes masked out of 694 total bytes). Zero ad-hoc wildcards, zero padding/truncation.
- **Double-build determinism**: Two clean builds (`b3_build_a`, `b3_build_b`) produce byte-identical bodies and relocation lists (`double_build_deterministic: true`).
- **Negative & corruption controls** (`verify.py --self-test`):
  - Single-bit flip at non-relocation offset `0` rejected (`2/2`).
  - Relocation offset shifted by `+1` rejected (`2/2`).
  - Invalid relocation kind (`999`) rejected (`2/2`).
  - Truncated body (`len - 1`) rejected (`2/2`).

## Results and limitations

| Window ID | Range (VA) | Size (B) | Raw-Equal (B) | Reloc (B / count) | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-i3913-fees-credit-fee-secondary-3c1a250` | `0x3c1a250..0x3c1a3eb` | 411 | 368 | 52 / 13 | 0 |
| `node115-fp-i3913-fees-credit-fee-extra-3c1a3f0` | `0x3c1a3f0..0x3c1a50b` | 283 | 260 | 28 / 7 | 0 |
| **Total** | **2 windows** | **694** | **628** | **80 / 20** | **0** |

- **Gate request**: None (`identity` remains `false`; this packet adds 2 verified first-party `fees` windows toward full-scope closure).
