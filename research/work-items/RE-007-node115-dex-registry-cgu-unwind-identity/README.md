# RE-007 · Unwind records and exception tables of 257 `dex-registry` windows (Wave 1)

- **Component:** `dex-registry` (acceptance issue #3920; `identity` gate remains `false` pending remaining unwind windows, denominator audit, and `@verifier` review)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline with empty `CARGO_HOME` and **0 `crates.io` registry entries** across all 14 source harnesses (`8` direct `rustc` harnesses + `2` zero-registry Cargo probes + `4` zero-registry Cargo ThinLTO harnesses)
- **Claim status:** Observation (byte-for-byte `.eh_frame` CIE/FDE, `.eh_frame_hdr`, and `.gcc_except_table` LSDA comparison of 257 disjoint registered `component == "dex-registry"` windows). No code window is added or modified and no gate is flipped.

## Result (`records.json`, `offline.log`)

Verifies **257 / 546** (`47.07%` of windows; **`291,797 / 518,295 B` = `56.30%`** of all registered `dex-registry` `.text` bytes) across 14 zero-registry offline harnesses:

| Check per window | Equal |
| --- | ---: |
| Registered under `component == "dex-registry"` with matching `target_body_sha256` | 257 / 257 |
| Compiled body equals target outside relocation fields (binding) | 257 / 257 |
| FDE address range equals window size (`291,797 B` code total) | 257 / 257 |
| `.eh_frame_hdr` binary-search entry points at that exact FDE | 257 / 257 |
| CIE record byte-for-byte (`zR`: 138/138; `zPLR` outside 4-B personality pcrel: 119/119) | 257 / 257 |
| `zPLR` personality pointer resolves to `0x64efa28` (`R_X86_64_RELATIVE` → `0x5cad7b0` `rust_eh_personality`) | 119 / 119 |
| FDE call-frame program byte-for-byte (`9,011 B` CFA total; `254` raw-object exact + `3` object-end 4-B zero-tail LLD strips) | 257 / 257 |
| `.gcc_except_table` LSDA byte-for-byte (`7,822 B` LSDA total) | 119 / 119 |
| Negative corruption controls rejected (`--self-test`) | 7 / 7 |

### Per-harness breakdown (14 zero-registry harnesses, 0 `crates.io` deps)

| Source harness | Mode | Windows | Code bytes | `zR` | `zPLR` | CFA raw exact | 4-B obj-end pad | LSDA exact |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `RE-001-node115-first-party-byte-census` | `rustc` | 120 | 18,739 | 120 | 0 | 120 | 0 | 0 |
| `RE-007-node115-dex-registry-identity-batch-9` | `cargo_harness` | 40 | 106,813 | 12 | 28 | 40 | 0 | 28 |
| `RE-007-node115-dex-registry-logic-byte-matches` | `rustc` | 31 | 5,124 | 0 | 31 | 31 | 0 | 31 |
| `RE-007-node115-dex-registry-identity-batch-10` | `cargo_harness` | 20 | 69,518 | 1 | 19 | 20 | 0 | 19 |
| `RE-008-alt-exchange-book-records` | `cargo_harness` | 20 | 53,333 | 0 | 20 | 20 | 0 | 20 |
| `RE-007-node115-dex-registry-identity-batch-11` | `cargo_harness` | 6 | 28,918 | 0 | 6 | 6 | 0 | 6 |
| `RE-007-node115-dex-registry-slot-lifecycle` | `cargo_probe` | 4 | 2,448 | 1 | 3 | 4 | 0 | 3 |
| `RE-007-node115-dex-registry-register-asset` | `cargo_probe` | 4 | 2,116 | 1 | 3 | 4 | 0 | 3 |
| `RE-001-i3920-hip3-check-and-subdeployers` | `rustc` | 4 | 1,717 | 1 | 3 | 3 | 1 | 3 |
| `RE-007-node115-dex-registry-register-generic` | `rustc` | 3 | 1,365 | 0 | 3 | 1 | 2 | 3 |
| `RE-007-node115-dex-registry-user-state-scan` | `rustc` | 2 | 768 | 2 | 0 | 2 | 0 | 0 |
| `RE-007-node115-dex-registry-perp-fold` | `rustc` | 1 | 407 | 0 | 1 | 1 | 0 | 1 |
| `RE-007-node115-dex-registry-name-guard` | `rustc` | 1 | 329 | 0 | 1 | 1 | 0 | 1 |
| `RE-007-node115-dex-registry-pdi-dispatch` | `rustc` | 1 | 202 | 0 | 1 | 1 | 0 | 1 |
| **Total** | **14 harnesses** | **257** | **291,797** | **138** | **119** | **254** | **3** | **119** |

Note on the 3 `4-B obj-end pad` rows (`RE-001-i3920-hip3-check-and-subdeployers` × 1, `RE-007-node115-dex-registry-register-generic` × 2): LLVM aligns the final FDE of a relocatable `.o` file to an 8-byte boundary by appending four trailing `DW_CFA_nop` (`0x00`) bytes, which LLD strips to 4-byte alignment when that FDE is not final in its linked CGU object. Each such row is explicitly flagged (`last_in_object: true`, `target_last_in_object: false`) and verified byte-for-byte after removing only that 4-byte zero tail — never silently stripping arbitrary padding.

## Reproduction and Evidence

- **Change types:** non-ui
- **Test results:** [offline.log](offline.log) (`verify.py --self-test`, fresh empty-`CARGO_HOME` `verify.py --rebuild`, `unittest`, and `tools/verify_packets.py`)
- **Proof of change:** [records.json](records.json) + [verify.py](verify.py) + `tests/test_dex_registry_cgu_unwind_identity_115.py`
- **Runtime logs:** Static ELF parsing and offline compilation only ([offline.log](offline.log)). No captured node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-cgu-unwind-identity/verify.py --self-test
python3 -B research/work-items/RE-007-node115-dex-registry-cgu-unwind-identity/verify.py --rebuild
python3 -B -m unittest -v tests/test_dex_registry_cgu_unwind_identity_115.py
```

## Limits

- Covers 257 of the 546 currently registered `dex-registry` windows (the remaining 289 windows — mostly older `serde-thinlto`/`serialize` census harnesses that still carry `crates.io` `Cargo.lock` entries or `batch-1..8`/`clearinghouses-wave2` — will be covered in Wave 2 once migrated to zero-registry harnesses or vendored workspaces).
- Does not claim full `dex-registry` `identity: true`; denominator audit, remaining unattributed FDE disposition, and `@verifier` review remain open.
