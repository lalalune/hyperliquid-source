# RE-001 #3923 · Node #115 `abci` BLP Mode-Priced Book-Match & Settle Dispatch (`0x5609df0..0x5609fa1`, `433 B`)

Part of #3923 (`abci`; cross-referenced with #3908 `assets` and #3925 `vaults`). Builds on prior static observations in `RE-008-blp-mode-call-115` and sibling mode-priced dispatch reconstruction `RE-001-i3925-vaults-mode-order`.

- **Target binary:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), static ELF analysis only (never executed).
- **Target FDE:** `0x5609df0..0x5609fa1` (`433 B`, FDE index `107382`, FDE VA `0xf87000`, `CIE 0xca6ed8`, `LSDA = None`).
- **Direct caller provenance:** Binary-wide scan confirms `0` `E9` tail callers, `0` `.rela.dyn` references, and exactly `7` direct `E8` call sites (`0x54d1f4c`, `0x5581e16`, `0x5581f07`, `0x5581f90`, `0x558204d`, `0x5588501`, `0x55885d9`) across 3 caller FDEs, including 2 call sites inside registered FDE `107116` (`0x55883a0..0x5588661`, `node115-dcopy-55883a0`).

## Clean-Room Reconstruction & Comparison

The `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0 (59807616e 2026-04-14)` harness in `harness/src/main.rs` (built offline with `opt-level = 3, lto = "thin", codegen-units = 16`, compiled bytes stored as plain UTF-8 hex in `body.hex`) reproduces:

- **Extent:** exact `433 / 433 B`, `LSDA = None`
- **Raw byte equality:** `416 / 433 B` (`96.07%`)
- **Non-relocation equality:** **`413 / 413 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **External witnesses (`5/5` 4-byte RIP-relative slots verified):**
  - `+0x046` (`R_X86_64_PLT32`): `0x57cbe30` (`node115-i3908-spot-available-by-mode-57cbe30`, mode price selection)
  - `+0x0d5` (`R_X86_64_PLT32`): `0x5492440` (FDE `106638`, `0x5492440..0x5493013`, book-match step returning `Result<Option<MatchOutcome>, MatchSmallErr>`)
  - `+0x10c` (`R_X86_64_GOTPCREL`): GOT `0x64df508` (`R_X86_64_GLOB_DAT` `memcpy@GLIBC_2.14`, first `0x10f`-byte outcome copy)
  - `+0x147` (`R_X86_64_GOTPCREL`): GOT `0x64df508` (`R_X86_64_GLOB_DAT` `memcpy@GLIBC_2.14`, second `0x10f`-byte outcome copy)
  - `+0x183` (`R_X86_64_PLT32`): `0x55a05d0` (`node115-node115-exchange-health-check-55a05d0`, settlement returning `Result<(), MatchSmallErr>` with `Ok(()) == 0x11`)

## Honest Scope & Gates

All crate, type, field, and function names in `harness/src/main.rs` are clean-room descriptive placeholders grounded in observed offsets, constants, and call edges, not recovered private identifiers. Caller FDEs, the three callee FDEs, and twin FDE `0x5609fb0` (differing only in settlement callee `0x55a03c0`) remain outside this packet. This packet registered no window itself. The registry has the function as `node115-exchange-blp-mode-dispatch-5609df0` (component exchange as a lead, R7, weak, the owner is not proved: the offsets of its receiver fit Locus or Exchange. Issue #3923 and the word abci in the names here are the place where the work was filed). The packet is additive: no existing or pinned file is modified, and no captured binary is executed.

## Offline Verification

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-i3923-abci-blp-mode-dispatch-5609df0
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_blp_mode_dispatch_5609df0_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
