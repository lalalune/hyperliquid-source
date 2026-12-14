# RE-002 · Node #115 92-Component-Gate, Offline Lockfile, & 11-Release-Requirement Scorecard

Issue #3929 (Node #115 acceptance audit — unified quantitative ledger for all 92 component gates, all 27 core workspace/component `Cargo.lock` files + 277 top-level `src/` crates, and all 11 release requirements).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

What is the current live acceptance posture across all 92 component gates (`research/progress.json`), offline `Cargo.lock` containment across all 27 core `hl-node` workspace/component crates and 277 top-level `src/` crates, and all 11 release requirements of #3929?

Measured directly from the repository by [scorecard_audit.py](scorecard_audit.py) and preserved in [scorecard.json](scorecard.json):

### 1. 92 Component Acceptance Gates (`research/progress.json` vs `research/components.json`)

| Gate | Passed | Open | Invariant verified |
| --- | ---: | ---: | --- |
| `mapped` | 23 / 23 | 0 | All 23 components listed in both registries |
| `built` | 23 / 23 | 0 | Zero missing evidence files referenced in `progress.json` |
| `behavior` | 23 / 23 | 0 | Target-grounded behavioral test packets on disk |
| `identity` | 0 / 23 | 23 | 23 / 23 still have `total_function_windows: null` (0 invalid gate flips) |
| **Total** | **69 / 92** | **23 / 92** | Honest full-scope gate accounting preserved |

### 2. Offline `Cargo.lock` Containment Audit (27 Core Crates & 277 Top-Level `src/` Crates)

- **Core `hl-node` workspace + 26 direct component crates (`27` crates total):**
  - `27 / 27` have a committed `Cargo.lock`.
  - `24 / 27` (including `src/hl-node/Cargo.lock` with 274 packages) have **0 external `crates.io` sources**.
  - **3 / 27** standalone lockfiles still carry external `crates.io` entries:
    - `src/net-utils/Cargo.lock`: **46 / 125** external packages (`tokio`, `rand`, `rayon-core`, `anyhow`, `futures-util`, `parking_lot`, etc.)
    - `src/action-dispatch/Cargo.lock`: **19 / 115** external packages (`rust_decimal`, `serde`, `serde_json` + transitive deps; already patched locally inside `src/hl-node/Cargo.toml`)
    - `src/exchange/Cargo.lock`: **19 / 201** external packages (inherited via `action-dispatch`; patched locally inside `src/hl-node/Cargo.toml`)
- **All top-level `src/*/Cargo.toml` crates (`277` crates in snapshot):**
  - `276 / 277` have a committed `Cargo.lock` (`1` without lockfile).
  - **`273 / 277` (`98.56%`) are 100% offline-locked (`0` external sources)**; only the same 3 crates (`net-utils`, `action-dispatch`, `exchange`) carry external sources.

### 3. 11 Release Requirements Unified Ledger

| ID | Release Requirement | Status | Grounded evidence / primary blocker |
| --- | --- | --- | --- |
| RR-01 | First-party implementation | open | 69/92 gates (`0/23` `identity`), 0 unlisted `src/` dirs |
| RR-02 | Private forks & unassigned code | open | 8/8 `.rodata` `z_forks` enumerated ([RE-002-i3929-release-got-rodata-data-audit](../RE-002-i3929-release-got-rodata-data-audit/README.md)); 7 forks remain unclosed |
| RR-03 | Public dependencies & system libs | open | `hl-node` offline (27 vendored); 3 standalone lockfiles, 4/7 `DT_NEEDED`, 104/131 `z_vendor` crates remain |
| RR-04 | Data & executable integration | open | 100% `.got`/`.got.plt`/C++ CIE (`4,677/4,677`) audited ([RE-002-i3929-release-relro-vtable-unwind-audit](../RE-002-i3929-release-relro-vtable-unwind-audit/README.md)); Rust `rust_eh_personality` 42.48 MB & `hl-node` 0.75% `.text` remain |
| RR-05 | Source & license closure | partial | SBOM verified ([RE-002-i3929-release-source-license-bom](../RE-002-i3929-release-source-license-bom/README.md)); 60 first-party manifests omit explicit `package.license = "MIT"` |
| RR-06 | Integrated executable | partial | Offline Rust 1.95.0 + LLD 22.1.2 build & 52/52 tests verified ([RE-002-i3929-release-executable-elf-audit](../RE-002-i3929-release-executable-elf-audit/README.md)); awaits async/TLS/RocksDB parity |
| RR-07 | Docker delivery | partial | Digest-pinned offline Linux/amd64 Dockerfile verified; awaits full executable parity |
| RR-08 | Network compatibility | open | Loopback TCP sync verified; live Mainnet/Testnet networking disabled & unauthorized |
| RR-09 | Synchronization & validation | partial | Offline checkpoint replay & BLAKE3 roots pass; live sync open |
| RR-10 | APIs & operations | partial | Localhost `/health`, `/info`, `/evm` pass; production load/ops open |
| RR-11 | Supervisor delivery | conditional | Direct container startup documented; `hl-visor` not currently required |

## Controls and limits

1. Duplicate-key-safe JSON parsing (`_unique_object` hook) and live verification of every `research/progress.json` evidence file path.
2. **Negative & corruption controls** (`scorecard_audit.py --self-test` and `tests/test_audit_i8595_component_gates_scorecard_115.py`): rejects missing progress evidence file, `identity=true` without a measured `total_function_windows` denominator, regressed `behavior` gate count, missing component in `progress.json`, external `source` in `src/hl-node/Cargo.lock`, and missing release requirement entry (6/6 fail closed).
3. **Limits:** This packet audits and enforces release-gate accounting invariants without claiming closure of any open `identity` gate or release requirement.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-component-lockfile-and-gates-scorecard
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/scorecard_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_component_gates_scorecard_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
