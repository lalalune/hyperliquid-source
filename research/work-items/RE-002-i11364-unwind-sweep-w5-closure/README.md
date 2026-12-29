# RE-002 #11364 — Wave 5 Multi-Component First-Party Unwind Closure (`dex-registry`, `assets`, `consensus`, `abci`)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep compiles and verifies **24 previously unregistered first-party `.eh_frame` / LSDA unwind records** across four components (`dex-registry`, `assets`, `consensus`, `abci`), achieving **`24/24` `equal` verdicts** (`0` `padding`, `0` differing; **`2148` FDE bytes** and **`1214` LSDA bytes** across **`14` LSDA tables**).

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5 (`bdf0209e0`) | Added by W5 | After W5 (`bdf0209e0` + W5) | Covered by Open PRs (`#65099`/`#66583`/`#62988`) | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `dex-registry` (`#3920`) | `600` | `589` | `+6` | `595/600` | `5` (`4` in `#66583` + `1` in `#62988`) | **`0`** |
| `assets` (`#3908`) | `1013` | `998` | `+5` | `1003/1013` | `8` (`7` in `#66583` + `1` in `#65099`) | **`2`** |
| `consensus` (`#3926`) | `760` | `748` | `+3` | `751/760` | `5` (`#66583`) | **`4`** |
| `abci` (`#3923`) | `2360` | `2345` | `+10` | `2355/2360` | `1` (`#66583`) | **`4`** |
| **4-Component FP Subtotal** | **`4733`** | **`4680`** | **`+24`** | **`4704/4733`** | **`19`** | **`10`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131443`** (`+24` `equal` records; registered byte-windows covered `131418/134571` -> **`131442/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `73` VAs in open unwind PRs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14], `#67726` [8]), `0` overlap with `#62988` (`0x25d5950`, `0x2703230`, `0x4469de0`, `0x50bb630`), and `0` overlap with `#61679`.

## Verified Unwind Records (`24` / `24` `equal`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x22ebc70` | `abci` | `equal` | `63b0f2e78e4213e8` | `52` | `0` | `RE-009-node115-abci-live-exchange-json` |
| `0x230bc90` | `consensus` | `equal` | `f95c1a6dd115a131` | `140` | `73` | `RE-012-i3927-shared-message-drop` |
| `0x276e270` | `dex-registry` | `equal` | `4364df860aa4e6e8` | `152` | `61` | `RE-007-node115-dex-own-position-sales` |
| `0x2925b40` | `assets` | `equal` | `dfc4e59bda2f00e2` | `76` | `0` | `RE-001-node115-residual-spot-json` |
| `0x2928d10` | `assets` | `equal` | `171f2067d34caa8c` | `68` | `0` | `RE-009-i3923-abci-aqav2-token` |
| `0x3671c00` | `abci` | `equal` | `2ed74c9ec0a4cda1` | `68` | `0` | `RE-001-i3912-latest-rate-value-writer` |
| `0x3673480` | `abci` | `equal` | `44f31282306928d3` | `80` | `0` | `RE-001-node115-p06-f64-outline` |
| `0x3c434c0` | `assets` | `equal` | `d10fe7d6f9b02935` | `76` | `0` | `RE-001-node115-residual-pretty-pairs` |
| `0x3c466b0` | `assets` | `equal` | `171f2067d34caa8c` | `68` | `0` | `RE-009-i3923-abci-aqav2-token` |
| `0x415a7e0` | `abci` | `equal` | `ecbfe53679aa98fb` | `84` | `33` | `RE-008-node115-staking-address-set-writers` |
| `0x480e170` | `consensus` | `equal` | `40cd0215d1a21321` | `80` | `0` | `RE-008-node115-validator-config-visit-seq` |
| `0x520cd30` | `abci` | `equal` | `fdf34dca49179340` | `56` | `0` | `RE-008-i3928-staking-rmp-low` |
| `0x5575680` | `abci` | `equal` | `0605f205ff638edf` | `84` | `65` | `RE-009-node115-class-value` |
| `0x5575f60` | `abci` | `equal` | `0605f205ff638edf` | `84` | `65` | `RE-009-node115-class-value` |
| `0x5598040` | `dex-registry` | `equal` | `6bb4445146caf504` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x559cd60` | `dex-registry` | `equal` | `6bb4445146caf504` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x559d110` | `dex-registry` | `equal` | `eab6920f01fa8d5f` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x5637af0` | `abci` | `equal` | `0d645e5f029d2fe8` | `104` | `141` | `RE-008-staking-cstaking-drop` |
| `0x57e77f0` | `consensus` | `equal` | `866d6b8f76cc6c33` | `84` | `37` | `RE-008-node115-traced-link-send` |
| `0x5938fc0` | `dex-registry` | `equal` | `4364df860aa4e6e8` | `152` | `61` | `RE-007-node115-dex-own-position-sales` |
| `0x593a150` | `dex-registry` | `equal` | `4364df860aa4e6e8` | `152` | `61` | `RE-007-node115-dex-own-position-sales` |
| `0x5a04e40` | `abci` | `equal` | `5bb55264ba4979c8` | `84` | `205` | `RE-009-node115-apply-block` |
| `0x5a06600` | `abci` | `equal` | `683599fb5b7c85de` | `84` | `229` | `RE-009-node115-apply-block` |
| `0x5a2b210` | `assets` | `equal` | `171f2067d34caa8c` | `68` | `0` | `RE-009-i3923-abci-aqav2-token` |

### Notes on Exact-Copy Source Provenance

Five registered first-party functions in `assets` and `abci` are byte-identical `.text` / `.eh_frame` clones of another registered monomorphization compiled from the recorded source packet:
- `0x2928d10` and `0x5a2b210` (`assets`) match the `693 B` `equal` unwind (`171f2067d34caa8c`) compiled from `RE-009-i3923-abci-aqav2-token` (shared with `0x3c466b0`).
- `0x415a7e0` (`abci`) matches the `692 B` `equal` unwind (`ecbfe53679aa98fb`) compiled from `RE-008-node115-staking-address-set-writers` (shared with `0x41730d0`).
- `0x520cd30` (`abci`) matches the `363 B` `equal` unwind (`fdf34dca49179340`) compiled from `RE-008-i3928-staking-rmp-low` (shared with `0x282fc30`).
- `0x5637af0` (`abci`) matches the `5,761 B` `equal` unwind (`0d645e5f029d2fe8`) compiled from `RE-008-staking-cstaking-drop` (shared with `0x18a2700`).

Every record was independently verified against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`, `cause="equal"`) and `tools/unwind_registry.py` (`validate_unwind_record`).

## Honest Limits & Audited Unclosed Targets

### Remaining 10 Unclosed Registered First-Party Unwinds Across the 4 Target Components
1. **`dex-registry` (`0` remaining)**: all `600/600` registered FP unwinds are covered across `bdf0209e0` (`589`), W5 (`+6`), `#66583` (`+4`), and `#62988` (`+1`).
2. **`assets` (`2` remaining)**:
   - `0x366d200` (`RE-004-i3908-perp-price-view`, `3,340 B`): `src/node115-assets/src/pdi.rs` on `bdf0209e0` does not yet define `PerpAsset::wire_id()` (noted in `RE-004-i3908-perp-price-view/README.md` as an accompanying RE-004 change).
   - `0x55c86c0` (`1,439 B`): no self-contained standalone offline rebuild script in `bdf0209e0`.
3. **`consensus` (`4` remaining)**:
   - `0x4fbbdc0` (`RE-008-node115-consensus-identity-batch-4`, `393 B`): `root.rs` includes `#[path = "node/src/consensus/rpc.rs"]` and `forward.py` relies on a custom LLVM pass in `RE-008-node115-consensus-identity-batch-1`.
   - `0x595ec00` (`RE-001-foundation-peer-tracker`, `1,751 B`): `build.sh` delegates to `../RE-001-foundation-tracker-bindings/build.sh`, which is not committed on `bdf0209e0`.
   - `0x25fbb90` (`10,646 B`) and `0x5a72580` (`846 B`): no self-contained standalone offline rebuild script in `bdf0209e0`.
4. **`abci` (`4` remaining)**:
   - `0x2d23610` (`8,204 B`) and `0x2d25620` (`8,099 B`, `RE-009-i3923-catchup-selector-115`): `0x2d25620` genuinely compiles to `8,036 B` vs `8,099 B` on `bdf0209e0` (blocked on pending catchup PR `#59758`).
   - `0x3678140` (`RE-010-alt-action-deserializers`, `931 B`, copy of `0x289be20`): `rebuild.py` requires multi-CGU path-pinned builds (`UNITS=(24, 16, 5, 4, 3)`); `cgu=16` compiled cleanly without emitting the `931 B` match.
   - `0x452aab0` (`RE-009-node115-i3923-step2-b`, `1,033 B`): `blocking` crate lockfile pins `signal-hook-registry 1.4.9`; unlocked offline compilation against `tokio 1.53.1` did not yield an exact `1,033 B` match.

### Audit of All `11` Global Differing Unwinds on `bdf0209e0`
On `bdf0209e0`, `11` registered windows carry differing unwind verdicts (`1` in `risk` [`0x447f950`, `cfa-and-table`] is already upgraded by open PR `#65099`; the remaining `10` were audited offline under `rustc 1.95.0`):
- **`5` `rayon_core` VAs (`0x5445590`, `0x5445d10`, `0x5446ce0`, `0x5447670`, `0x5447d10`)**: recompiled offline from `RE-002-node115-rayon-bridge-jobs` (`same_code=True`, `relaxed=True`) — all `5/5` genuinely produce `call-site-ranges` (not stale ledger rows).
- **`2` `node-runtime` VAs (`0x5a4c620`, `0x5a71040`)**: recompiled offline from `RE-012-i3927-node-runtime-first-party-logic-wave7` and `RE-012-node115-channel-forwarder-inlined` (`same_code=True`, `relaxed=True`) — both `2/2` genuinely produce `call-site-ranges`.
- **`2` `rust-alloc` VAs (`0x23a5800`, `0x516a430`) & `1` `rust-core` VA (`0x5a3d650`)**: retained as existing differing ledger entries (no `equal`/`padding` upgrade observed under unmodified offline `rustc 1.95.0`).

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
