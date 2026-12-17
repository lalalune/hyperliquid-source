# RE-010 Node #115 Action-Dispatch Arm & Wrapper Admission Emulation (`behavior`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-dispatch` (Issue #3924)
- **Claim status:** Observation for all emulated control-flow, callee targets, register arguments, flag/clock call counts, error bytes/codes, and binary mutation controls; inference for action variant names inherited from `RE-010-node115-dispatch-switches`. Supports the `action-dispatch` `behavior` gate (`#356`); does not alter `identity`.

## Purpose (Closes Verifier Audit #356 `action-dispatch` `behavior` Checklist)

Prior emulation covered only the central router `0x2bda7c0` and isolated action handlers. This packet runs pinned node #115 machine code offline in `tools/x86_115.py` (the binary is never executed; its bytes are read as data after the SHA-256 check in `x86_115.py`) across all six compiled routers, all three inner-router inline guard sets, and all 276 outer-router entry wrappers (92 actions x 3 copies), and differentially checks the resulting `vectors.tsv` against the Rust reconstruction in `src/action-dispatch/tests/behavior_emulation_115.rs`.

## Coverage Summary (`vectors.tsv`, 1,872 rows)

| Section | Scope | Vectors | Result |
| --- | --- | ---: | --- |
| **A** | All 6 compiled routers (`central/timed/recording` outer `0x2bda7c0`/`0x54a3a00`/`0x54a2f90` + inner `0x2bdbaa0`/`0x55f99b0`/`0x55faa80`) x all 92 actions (`0x86..=0xe1` + niche `< 0x86` tags `0`, `0x85` -> arm 20) x `flag_50 in {0,1}` x `dl in {0,1}` x `evm in {0,1}` | **1,520** | **1,520 / 1,520 pass** |
| **G** | All 3 inner routers x inline special-arm guards: arm 0 (`0x0e` Ok), arm 61 (`cwithdraw` `>= 0x0ccccccccccccccc` -> `0x0f / 0x154`), arms 63/64 (`b9a == 3` -> `0x0f / 0x91`), arm 75 (`evm == 0` -> `0x0f / 0x92`), including binary-observed recording-copy offsets (`0x170a` / `0x4e1d` vs `0xb9a` / `0x42ad`) | **66** | **66 / 66 pass** |
| **B** | All 3 copies x all 92 outer-router entry wrappers (`276` FDEs): dynamic error injection at every `cmp [..], 0x1a2` admission/freeze check verifies handler suppression + `0x0f / 0x123` return, freeze-before-admission order, and handler / shared-callee reachability | **276** | **260 complete, 16 residual** |
| **C** | Binary-mutation negative controls (jump-table override, `0x501d` mask patch, arm-1 call disp patch, niche threshold `sub rax, 0x86 -> 0x87`, timed-inner `dl` `jne -> je`, wrapper freeze `0x1a2 -> 0x1a3`, admission `0f 85 -> 0f 84`, handler call disp patch, arm-63 `cmp al, 3 -> 4`) | **10** | **10 / 10 pass** |

### Documented Wrapper Residuals (16 / 276 — Not Credited as Complete)

Under zero-initialized state, 16 of 276 wrappers exit early or require populated domain maps/lookups before reaching the downstream handler (6 in `central`, 5 in `timed`, 5 in `recording`):

- `23` (`validator_l1_status`, all 3 copies): passes freeze + admission checks, then returns `0x0f / 0x2c` on empty validator `BTreeSet`.
- `29` (`spot_send`, all 3 copies): GOT token parser `0x46dbba0` returns `0x107` before freeze/admission.
- `33` (`sub_account_spot_transfer`, `central` only): passes freeze + admission checks, then dereferences null return from unmodeled user-state lookup `0x2a8a770`.
- `65` (`evm_user_modify`, all 3 copies): passes freeze + admission checks, then returns `0x0f / 0x92` because zero state has EVM disabled (`0x42ad` / `0x4e1d`).
- `71` (`system_send_asset`, all 3 copies): token bounds check returns `0x0f / 0xfa` before freeze/admission.
- `82` (`hip3_liquidator_transfer`, all 3 copies): GOT perp lookup `0x446af70` returns null/early before freeze/admission.

## Reproduce & Verify

```sh
python3 research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py
python3 -m unittest tests.test_action_dispatch_behavior_emulation_115
(cd research/work-items/RE-010-node115-dispatch-arm-emulation && sha256sum -c MANIFEST.sha256)
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test behavior_emulation_115
```
