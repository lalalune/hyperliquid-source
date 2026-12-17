# RE-007 (#3925) batch 8: `vaults` JSON PrettyFormatter serializers (9 FDEs, +7,155 B)

- **Component:** `vaults` (Issue #3925 — `l1/src/sub_account.rs`, `l1/src/vault/mod.rs`)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain & profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `-C codegen-units=256`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.154"` (all patched to in-repo `src/*/vendor/`, **0 `crates.io` registry entries** in `harness/Cargo.lock`, verified in an empty `CARGO_HOME`).
- **Claim status:** Observation + independently authored clean-room Rust rebuild covering 9 complete `#115` `.eh_frame` FDEs (`+7,155 B`, `6,279/6,279` non-relocation bytes equal = `100.00%`, `0` extent mismatches). Static verification only; captured binary never executed. `vaults.gates.identity` stays `false`.

## Matched FDEs (9 complete `.eh_frame` FDEs, +7,155 B)

| Window ID | VA Range | Bytes | Struct | Unmasked Equal | Raw Equal | Keys Verified | Controls |
| --- | --- | ---: | --- | ---: | ---: | --- | ---: |
| `node115-i3925-b8-vaults-274bc70` | `0x274bc70..0x274bfb4` | 836 | `SubAccount` (CGU-1) | 740/740 | 740 | `n`, `s`, `m` | 741/741 |
| `node115-i3925-b8-vaults-366b500` | `0x366b500..0x366b844` | 836 | `SubAccount` (CGU-2) | 740/740 | 749 | `n`, `s`, `m` | 741/741 |
| `node115-i3925-b8-vaults-4d6e0f0` | `0x4d6e0f0..0x4d6e434` | 836 | `SubAccount` (CGU-3) | 740/740 | 751 | `n`, `s`, `m` | 741/741 |
| `node115-i3925-b8-vaults-28ba160` | `0x28ba160..0x28ba530` | 976 | `Vault` (CGU-1) | 836/836 | 840 | 10 key anchors | 837/837 |
| `node115-i3925-b8-vaults-44a6320` | `0x44a6320..0x44a66f0` | 976 | `Vault` (CGU-2) | 836/836 | 851 | 10 key anchors | 837/837 |
| `node115-i3925-b8-vaults-4d7ea60` | `0x4d7ea60..0x4d7ee30` | 976 | `Vault` (CGU-3) | 836/836 | 855 | 10 key anchors | 837/837 |
| `node115-i3925-b8-vaults-28ba5b0` | `0x28ba5b0..0x28ba7ed` | 573 | `FollowerOwnership` (CGU-1) | 517/517 | 517 | `f`, `b` | 518/518 |
| `node115-i3925-b8-vaults-44a6f30` | `0x44a6f30..0x44a716d` | 573 | `FollowerOwnership` (CGU-2) | 517/517 | 519 | `f`, `b` | 518/518 |
| `node115-i3925-b8-vaults-4d7f170` | `0x4d7f170..0x4d7f3ad` | 573 | `FollowerOwnership` (CGU-3) | 517/517 | 523 | `f`, `b` | 518/518 |

Closes **4 bracketed residuals** from `RE-001-node115-vaults-mapped-inventory` (`0x366b500`, `0x4d6e0f0`, `0x4d7ea60`, `0x4d7f170`) plus all **5 sibling ThinLTO CGU twins** (`0x274bc70`, `0x28ba160`, `0x44a6320`, `0x28ba5b0`, `0x44a6f30`) with exact `.rodata` key-literal verification on every single copy.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-node115-vaults-identity-batch-8/verify.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-node115-vaults-identity-batch-8/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_vaults_identity_batch8_115 -v
(cd research/work-items/RE-007-node115-vaults-identity-batch-8 && sha256sum -c MANIFEST.sha256)
```
