# RE-001: Node #115 23-Component FDE/CFG Function-Window Denominators

- Component ID: all 23 components in `research/components.json`.
- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `5f4640641b0c3c2c9edc2f512b47fa345ad3cfde`.
- Claim status: observation for ELF `.eh_frame` FDEs, `.data.rel.ro` `core::panic::Location<'static>` structs, verified `research/byte-windows.json` mappings, and direct-call/RIP-LEA edges; deterministic static lower-bound inference for component-exclusive CFG ownership.
- Scope included and excluded: includes all 135,313 `.eh_frame` FDEs (`82,661,417` `.text` bytes), all 8,475 `.data.rel.ro` `core::panic::Location<'static>` structs (180 first-party `.rs` files + 47 `z_forks` files), and full direct-call / inter-FDE jump / RIP-relative function-pointer LEA closure. Excludes captured binary execution, runtime profiling, indirect/vtable dynamic call resolution, and editing any acceptance gate in `research/progress.json`.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-component-denominators/verify.py
python3 research/work-items/RE-001-node115-component-denominators/verify.py --recompute
python3 -m unittest tests.test_component_denominators_115
```

Tool requirements: Python 3.10+, GNU `objdump` (tested with GNU Binutils 2.42 on Ubuntu 24.04 x86-64), and `work/index/node-115-fde.tsv` produced by `make fde-index`. Zero target execution.

## Evidence

### Global Partition of All 135,313 Node #115 FDEs (`82,661,417` bytes)

| Partition bucket | FDE count | `.text` FDE bytes | Share of FDEs |
| --- | ---: | ---: | ---: |
| Known dependency / vendored / sysroot (`byte-windows` dep ∪ non-first-party `Location`) | 90,205 | 61,168,587 | 66.66% |
| **Assigned first-party disjoint (all 23 components)** | **9,830** | **7,586,251** | **7.26%** |
| Residual unattributed: reachable only from first-party (multi-component / unclosed) | 2,865 | 1,247,824 | 2.12% |
| Residual unattributed: reachable only from dependencies | 22,669 | 9,747,957 | 16.75% |
| Residual unattributed: reachable from both first-party and dependencies | 3,405 | 1,303,773 | 2.52% |
| Residual unattributed: unreachable via direct call / RIP-LEA (vtable/indirect/leaf) | 6,339 | 1,607,025 | 4.68% |
| **Total** | **135,313** | **82,661,417** | **100.00%** |

Full static disassembly scanned all `135,313` FDEs: `31,420` FDEs reference at least one `.data.rel.ro` `core::panic::Location` struct, `108,615` contain direct inter-FDE call/jump edges, and `36,675` contain RIP-relative LEAs targeting another FDE start. Across first-party seeds, `473` FDEs reference panic locations from multiple components due to cross-component LTO/monomorphization inlining.

### Per-Component FDE/CFG Denominator Lower Bounds (All 23 Components)

| Component | Direct `Location` FDEs | First-Party `byte-windows` FDEs | Exclusive CFG Closure FDEs | Disjoint FDE Denominator | Inclusive FDE Denominator | Disjoint FDE Bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 829 | 715 | 842 | 2015 | 2094 | 1,695,281 |
| `serialization` | 99 | 61 | 30 | 154 | 180 | 63,965 |
| `storage` | 21 | 69 | 20 | 103 | 105 | 53,136 |
| `transport` | 61 | 92 | 25 | 126 | 158 | 106,766 |
| `consensus` | 54 | 268 | 138 | 457 | 458 | 361,694 |
| `node-runtime` | 99 | 113 | 150 | 324 | 353 | 357,316 |
| `abci` | 41 | 139 | 395 | 554 | 554 | 278,054 |
| `action-wire` | 15 | 669 | 5 | 677 | 680 | 238,241 |
| `action-dispatch` | 0 | 174 | 128 | 302 | 302 | 245,139 |
| `exchange` | 96 | 283 | 72 | 380 | 440 | 173,472 |
| `orderbook` | 173 | 421 | 34 | 499 | 610 | 229,209 |
| `risk` | 125 | 510 | 18 | 552 | 653 | 140,959 |
| `assets` | 782 | 249 | 280 | 1232 | 1256 | 2,141,157 |
| `fees` | 2 | 149 | 0 | 150 | 150 | 35,505 |
| `vaults` | 11 | 129 | 0 | 130 | 140 | 29,455 |
| `bridge` | 6 | 137 | 30 | 173 | 173 | 73,906 |
| `evm` | 20 | 154 | 28 | 193 | 201 | 77,689 |
| `staking` | 5 | 417 | 23 | 445 | 445 | 145,674 |
| `dex-registry` | 373 | 292 | 178 | 707 | 809 | 713,614 |
| `l1-shared` | 31 | 79 | 75 | 174 | 181 | 103,857 |
| `info-api` | 131 | 168 | 66 | 250 | 254 | 123,026 |
| `evm-rpc` | 48 | 20 | 123 | 182 | 183 | 166,466 |
| `constants` | 4 | 51 | 0 | 51 | 52 | 32,670 |

## Implementation and comparison

- Verification script: `research/work-items/RE-001-node115-component-denominators/verify.py`
- Unit test: `tests/test_component_denominators_115.py`
- Negative controls enforced by `verify.py`: (1) inflated component denominator breaking global sum conservation, (2) dropped component vs `research/components.json`, (3) tampered README table row, (4) overlapping sample FDE VA across components.
- No Rust crate implementation or `research/progress.json` gate flip is performed in this packet.

## Results and limitations

- Establishes verified, disjoint static FDE/CFG lower-bound denominators for all 23 components totaling `9,830` FDEs (`7,586,251` `.text` bytes), addressing the `total_function_windows: null` gap identified in `RE-001-node115-progress-review-2026-12-11`.
- Explicit residual accounting separates the `2,865` shared/unclosed first-party-only FDEs (`1,247,824` bytes) from `22,669` dependency-only FDEs (`9,747,957` bytes), `3,405` shared fp+dep FDEs, and `6,339` indirect/vtable/leaf FDEs.
- Accounting note for `constants`: `research/progress.json` currently reports `68` normalized bodies (`51` first-party + `17` vendored/rust-core dependency windows in `research/byte-windows.json`), whereas strictly first-party FDEs total `51` disjoint (`52` inclusive). Before populating `total_function_windows` in `research/progress.json`, reconcile whether `constants` counts first-party windows only (`51`) or includes those 17 dependency helper windows.
- Requesting no gate change here. Next question: resolve indirect/vtable `.data.rel.ro` dispatch roots and classify the `2,865` shared first-party-only residual FDEs to tighten upper bounds per component.

## Later check: the caller rule (2026-12-17)

A [ten-fold hold-out](../RE-001-node115-fde-component-ownership/README.md#result-2-callers-are-weak-evidence-of-the-owner)
on reviewed windows tested the exclusive-caller rule used here. Where it names a component, it is right in 168 of
1,677 cases; 1,434 of the others are library code. The 2,660 functions added by that rule
are candidates, and the per-component totals that include them are not lower bounds. Five source files are also
mapped to a different component than in `research/components.json`.
A [scan for type names](../RE-001-node115-decoder-type-names/README.md) shows that about 15.2 MB of the "known
dependency" bytes are derived decoders of named, mostly first-party types.
The recorded numbers above are unchanged.
