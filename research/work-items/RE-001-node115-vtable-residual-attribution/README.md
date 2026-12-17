# RE-001: Node #115 `.data.rel.ro` Vtable & Extended CFG Residual FDE Attribution

- Component ID: all 23 components in `research/components.json` (`RE-001` / `RE-002` / Issue `#3929`).
- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `a37bd6b6b325f1c9757a3780c5fd9e7398b74a88`.
- Claim status: observation for `.data.rel.ro` Rust trait vtables, contiguous function-pointer tables, `.eh_frame` CIE counts, and `.text` RIP-relative constructor references; deterministic static closure for vtable co-membership and exclusive caller propagation.
- Scope included and excluded: covers all 135,313 `.eh_frame` FDEs (`82,661,417` `.text` bytes) and all `.rela.dyn` `R_X86_64_RELATIVE` entries pointing into `.text` from `.data.rel.ro`. Excludes target binary execution, runtime profiling, and editing any acceptance gate in `research/progress.json`.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-vtable-residual-attribution/verify.py
python3 research/work-items/RE-001-node115-vtable-residual-attribution/verify.py --recompute
python3 -m unittest tests.test_vtable_residual_attribution_115
```

## Evidence

### 1. `.data.rel.ro` Table & `.eh_frame` CIE Observations

- Structured `.data.rel.ro` function-pointer tables: **3,457** total (**1,102** Rust trait vtables `[drop_fn, size, align, method_0..]` + **2,355** contiguous function-pointer tables), covering **10,054** unique FDEs; plus **10,467** standalone `.data.rel.ro` FDE pointer slots.
- `.text` RIP-relative table constructors: **2,878** FDEs reference at least one `.data.rel.ro` table.
- `.eh_frame` CIE split across all 135,313 FDEs: `0xca6ed8` = `82,631`, `0x103d604` = `48,005`, `0x13d7108` (`__gxx_personality_v0` C++ native/RocksDB, 100% dependency, 0 first-party) = `4,677`.

### 2. Tightened Global Partition (Converged in 10 Rounds; Resolved 24,035 / 35,278 Baseline Residual FDEs)

| Partition bucket | FDE count | `.text` FDE bytes | Share of FDEs |
| --- | ---: | ---: | ---: |
| **Assigned first-party disjoint (all 23 components)** | **9,943** | **7,610,880** | **7.35%** |
| **Closed dependency / vendored / sysroot** (`+2,423` vtable, `+21,083` excl. CFG) | **114,127** | **70,210,020** | **84.34%** |
| Residual: reachable only from first-party (shared multi-component) | 2,840 | 1,241,842 | 2.10% |
| Residual: reachable only from dependencies (unclosed) | 1,770 | 1,218,810 | 1.31% |
| Residual: reachable from both first-party and dependencies | 3,347 | 1,275,032 | 2.47% |
| Residual: unreachable indirect / leaf FDEs | 3,286 | 1,104,833 | 2.43% |
| **Total** | **135,313** | **82,661,417** | **100.00%** |

### 3. Per-Component Tightened Disjoint Denominators (All 23 Components)

| Component | Seed FDEs | +Vtable FDEs | +Excl. CFG FDEs | Tightened Disjoint FDEs | Tightened Disjoint Bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1252 | 5 | 835 | 2013 | 1,693,664 |
| `serialization` | 150 | 0 | 30 | 154 | 63,965 |
| `storage` | 85 | 8 | 25 | 116 | 53,466 |
| `transport` | 133 | 0 | 27 | 128 | 107,104 |
| `consensus` | 320 | 2 | 139 | 460 | 365,782 |
| `node-runtime` | 203 | 2 | 156 | 332 | 358,244 |
| `abci` | 159 | 3 | 391 | 553 | 277,711 |
| `action-wire` | 675 | 2 | 2 | 676 | 238,506 |
| `action-dispatch` | 177 | 0 | 126 | 303 | 246,511 |
| `exchange` | 368 | 3 | 73 | 384 | 174,268 |
| `orderbook` | 576 | 40 | 49 | 554 | 239,933 |
| `risk` | 636 | 0 | 18 | 553 | 141,379 |
| `assets` | 976 | 0 | 277 | 1228 | 2,139,899 |
| `fees` | 150 | 0 | 0 | 150 | 35,505 |
| `vaults` | 140 | 0 | 0 | 130 | 29,455 |
| `bridge` | 143 | 0 | 29 | 172 | 73,597 |
| `evm` | 173 | 0 | 31 | 196 | 77,723 |
| `staking` | 422 | 0 | 20 | 442 | 145,033 |
| `dex-registry` | 631 | 0 | 176 | 705 | 713,496 |
| `l1-shared` | 106 | 2 | 73 | 174 | 104,583 |
| `info-api` | 188 | 19 | 60 | 263 | 126,178 |
| `evm-rpc` | 60 | 24 | 121 | 204 | 172,033 |
| `constants` | 54 | 0 | 0 | 53 | 32,845 |

### 4. Top Remaining Uncompared Dependency / Sysroot Clusters (by `Location`-Proven FDEs)

| Crate / Library | Uncompared `Location` FDEs | Uncompared `.text` Bytes |
| --- | ---: | ---: |
| `z_vendor/serde_json` | 5,183 | 7,893,458 |
| `z_vendor/rmp-serde` | 2,928 | 11,538,940 |
| `z_vendor/serde_core` | 2,080 | 1,594,327 |
| `z_vendor/serde` | 1,605 | 5,086,183 |
| `rustc/alloc` | 1,385 | 2,261,647 |
| `z_vendor/hashbrown-0.15.2` | 833 | 1,122,774 |
| `rustc/std` | 600 | 657,163 |
| `z_vendor/rayon-core` | 571 | 407,028 |
| `z_vendor/tokio` | 516 | 436,471 |
| `rustc/core` | 448 | 506,462 |
| `z_vendor/indexmap` | 380 | 647,111 |
| `z_vendor/rayon` | 267 | 182,660 |
| `z_vendor/h2` | 199 | 522,452 |
| `z_forks/hyper-fork` | 184 | 472,415 |
| `z_vendor/crossbeam-deque` | 141 | 180,909 |

## Implementation and comparison

- Verifier: `research/work-items/RE-001-node115-vtable-residual-attribution/verify.py`
- Unit test: `tests/test_vtable_residual_attribution_115.py`
- Negative controls: (1) broken global FDE count conservation, (2) component/global disjoint sum mismatch, (3) tampered README row, (4) overlapping sample FDE VA across components.

## Results and limitations

- Total attributed FDEs rose from `100,035 / 135,313` (`73.93%`) in `RE-001-node115-component-denominators` to **`124,070 / 135,313` (`91.69%`)**, cutting residual unattributed FDEs by **`24,035` (`68.1%`)** and cutting unreachable indirect/leaf FDEs nearly in half (`6,339 -> 3,286`).
- Remaining `11,243` residual FDEs (`4,840,517` B) are explicitly decomposed into shared multi-component first-party (`2,840`), shared fp+dep (`3,347`), unclosed dep-only (`1,770`), and unlinked indirect/leaf (`3,286`).
- Requesting no gate flip here. Next question: compile and relocation-match the top uncompared dependency clusters (`serde_json`, `rmp-serde`, `serde`, `rustc/alloc`, `rustc/std`, `hashbrown`, `rayon-core`, `tokio`, `hyper-fork`) to expand `RE-002` `#115` byte coverage.

## Later check: the caller rule (2026-12-17)

A [ten-fold hold-out](../RE-001-node115-fde-component-ownership/README.md#result-2-callers-are-weak-evidence-of-the-owner)
on reviewed windows tested the exclusive-caller rule used here. Where it names a component, it is right in 168 of
1,677 cases; 1,434 of the others are library code. The 2,658 functions added by that rule
are candidates, and the per-component totals that include them are not lower bounds. The rule also labels
some reviewed first-party functions as dependency code. Vtable co-membership was not tested.
The recorded numbers above are unchanged.
