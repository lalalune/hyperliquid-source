# RE-010 Node #115 Action-Dispatch Arm & Wrapper Admission Emulation (`behavior`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-dispatch` (Issue #3924)
- **Claim status:** Observation for all emulated control-flow, callee targets, register arguments, flag/clock call counts, error bytes/codes, memory write-backs, and binary mutation controls; inference for action variant names inherited from `RE-010-node115-dispatch-switches`. Supports the `action-dispatch` `behavior` gate (`#356`, `#3924`); does not alter `identity`.

## Purpose (Closes `#3924` Populated-State 276/276 Wrapper Emulation Milestone)

This packet runs pinned node #115 machine code offline in `tools/x86_115.py` (the binary is never executed; its bytes are read as data after the SHA-256 check in `x86_115.py`, and static instruction decoding uses `x86_115.decode` / `x86_115.decode_range` with zero external Python dependencies) across all six compiled routers, all three inner-router inline guard sets, and **all 276 / 276 (100%)** outer-router entry wrappers (92 actions x 3 copies) with populated state and native #115 helpers, and differentially checks the resulting `vectors.tsv` against the Rust reconstruction in `src/action-dispatch/tests/behavior_emulation_115.rs`.

## Coverage Summary (`vectors.tsv`, 1,946 data rows)

| Section | Scope | Vectors | Result |
| --- | --- | ---: | --- |
| **A** | All 6 compiled routers (`central/timed/recording` outer `0x2bda7c0`/`0x54a3a00`/`0x54a2f90` + inner `0x2bdbaa0`/`0x55f99b0`/`0x55faa80`) x all 92 actions (`0x86..=0xe1` + niche `< 0x86` tags `0`, `0x85` -> arm 20) x `flag_50 in {0,1}` x `dl in {0,1}` x `evm in {0,1}` | **1,520** | **1,520 / 1,520 pass** |
| **G** | All 3 inner routers x inline special-arm guards: arm 0 (`0x0e` Ok), arm 61 (`cwithdraw` `>= 0x0ccccccccccccccc` -> `0x0f / 0x154`), arms 63/64 (`b9a == 3` -> `0x0f / 0x91`), arm 75 (`evm == 0` -> `0x0f / 0x92`), including binary-observed recording-copy offsets (`0x170a` / `0x4e1d` vs `0xb9a` / `0x42ad`) | **66** | **66 / 66 pass** |
| **B** | All 3 copies x all 92 outer-router entry wrappers (`276` FDEs): populated state + native #115 helpers (`0x46dbba0`, `0x2a8a770`, `0x2db5da0`/`0x2424400`, `0x4dc91f0`/`0x4da56b0`, `0x446af70`), dynamic error injection at every static `cmp [..], 0x1a2` admission/freeze check verifying handler suppression + `0x0f / 0x123` return, freeze-before-admission order, and handler / shared-callee reachability | **276** | **276 / 276 complete (100%, 0 residual)** |
| **P** | Populated-state wrapper branch matrix covering accepting and rejecting paths across the 6 populated wrapper families (`23, 29, 65, 71, 82` in all 3 copies and `33` in `central`), differentially checked against Rust `SelectorState::select` and `Admission::handle` | **68** | **68 / 68 pass** |
| **C** | Binary-mutation negative controls (`A1..A5`, `B0..B3`, `G1`, plus `P1..P6` mutating live machine code in each of the 6 populated wrappers/helpers: `0x2c14784`, `0x46dbd0e`, `0x2c18b22`, `0x2c1d8b6`, `0x2c0c857`, `0x446afd6`) | **16** | **16 / 16 pass** |

### Populated-State Closure of the Final 16 / 276 Wrappers

All 16 formerly residual wrapper cases now execute natively through `tools/x86_115.py` on populated #115 exchange state with distinct non-zero 20-byte addresses and zero stubbed dispatch semantics:

- `23` (`validator_l1_status`, all 3 copies — `0x2c143d0`, `0x554ea60`, `0x553a870`): populated 2-key Rust `BTreeSet<Address>` leaf at `CTX1 + 0xdb8` (`central`/`timed`) / `+0x1928` (`recording`) scanned via libc `memcmp` (`0x64dfb50`); member reaches shared callee (`0x2dbf9f0` / `0x4dd8960`) with `0x0e`, empty/non-member rejects with `0x0f / 0x2c`.
- `29` (`spot_send`, all 3 copies — `0x2c09980`, `0x5524d10`, `0x5517f60`): native `#115` token parser `0x46dbba0` + `0x167ff90` + `0x1532ee0` + `0x14cac50` + `0x14cab60` + `0x15322e0` + `0x1539af0` executed via `Machine.real`; resolves `"USDC"` (`token=0`) and `"PURR"` (`token=1`) into `0x451e890`, passes freeze/admission, and reaches handler (`0x245b750` / `0x59d99d0` / `0x59d97f0`); rejects unknown `"NOPE"` (`0x107`), `len=101` (`0x158`), and `sends_disabled=1` (`0x108`).
- `33` (`sub_account_spot_transfer`, `central` — `0x2c186f0`): native `#115` user-state lookup `0x2a8a770` executed via `Machine.real` on a 1-entry user table (`CTX1 + 0x970/0x978`) and initialized `OnceLock<UserState>` default (`0x64e71a8`); verifies `+0x42ac` (`0x108`), sender and sub-account `+0x3c` transfer-class checks against `+0x7b8`/`+0x7b9` (`0x185`), all 3 `0x1a2` gates (`0x2c202b0`, `0x2c206b0`, `0x2c032c0`), and downstream callee `0x2c032c0`.
- `65` (`evm_user_modify`, all 3 copies — `0x2c1d590`, `0x5532980`, `0x5523dd0`): EVM enabled (`CTX1 + 0x42ad` / `+0x4e1d = 1`) + 2-key Rust `SmallMap`/`BTreeMap` leaf at `CTX1 + 0x3ff8` / `+0x4b68`, executing native `0x2db5da0`+`0x2424400` (`central`) and `0x4dc91f0`+`0x4da56b0` (`timed`/`recording`) via `Machine.real`; verifies `evm_disabled` (`0x92`), `payload=2` no-op skip (map untouched), and `payload=1` write-back to slot 1 (`+0x1c` `0x77 -> 0x01`, slot 0 `0x66` untouched).
- `71` (`system_send_asset`, all 3 copies — `0x2c0c520`, `0x5525680`, `0x552d160`): populated `dexes.len = 2` (`CTX1 + 0x7d0` / `+0x1340`), `tokens.len = 4` (`CTX1 + 0xb8`), valid `source_dex`/`dest_dex`/`token` payload (`ACT + 0x00..+0x28`); passes bounds checks into `0x451e890`, freeze, admission, and handler (`0x2c33690` / `0x55772d0` / `0x55770e0`) with all 3 `0x1a2` gates dynamically verified, while out-of-bounds dex (`0x156`) and token (`0xfa`) exit early.
- `82` (`hip3_liquidator_transfer`, all 3 copies — `0x2c0cb20`, `0x553ea80`, `0x5515e10`): populated `dexes` Vec (`CTX1 + 0x7c0` / `+0x1330`) with two `0x510`-byte `DexState` rows (`dexes[0]` root `+0x378 = i64::MIN`, `dexes[1]` named `"xyz"` `+0x50 = 1`) queried natively through `0x446af70` via `Machine.real` and libc `bcmp` (`0x64df9f8`); resolves `"xyz"` (`key=(2,1)`) and `""` (`key=(2,0)`), passes freeze/admission, and reaches handler (`0x285e370` / `0x5349b70` / `0x5349c80`); rejects `"nope"` (`0x156`) and `len=101` (`0x158`).

## Reproduce & Verify

```sh
python3 research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py --check
python3 -O research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py --check
diff -u research/work-items/RE-010-node115-dispatch-arm-emulation/offline.log <(python3 research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py --check)
python3 -m unittest tests.test_action_dispatch_behavior_emulation_115
(cd research/work-items/RE-010-node115-dispatch-arm-emulation && shasum -a 256 -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test behavior_emulation_115
```
