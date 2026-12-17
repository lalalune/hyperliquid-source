# RE-001: direct-call closure of component windows into the uncompared FDE residual (partial)

- **Task:** RE-001 (#115 function map), audit issue #3929. Feeds the identity-gate denominators; changes no gate or denominator.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed.
- **Inputs:** `registry-projection.tsv` and `residual.tsv` of [RE-001-node115-fde-residual-ledger](../RE-001-node115-fde-residual-ledger/README.md) (registry at `669b7cdf0`), `.eh_frame` via `tools/fde_extents.py`, Capstone 5.0.7. Runs on a shallow clone in about 4 s.
- **Bounded question:** which uncompared FDE extents are direct `call`/`jmp rel32` targets of the exact windows of a component, and which of them are reached only from that one component?

## Method

1. Disassemble every aligned first-party window that starts an FDE; keep direct call/jmp targets that start an uncompared extent.
2. Scan `.text` for every E8/E9 rel32 whose destination is one of those targets. Keep a site only if it is an instruction boundary of the disassembled FDE that contains it.
3. Record the owners of the verified caller FDEs (window owner, or `uncompared`). A target is **sole-component** when every verified caller is an exact window of one component.

Cross-check: for 0x21f7ff0, `objdump -d` over 0x1fd0000-0x5a00000 finds one call site, 0x28972cf, which lies in exchange window 0x2897160-0x2897359; the script records exactly one verified caller, from exchange (`offline.log`).

## Observations

1,589 uncompared extents (1,653,438 B) are direct targets of exact first-party windows. 992 of them (1,051,953 B) have verified direct callers from exactly one component.

| Component | Exact windows scanned | Uncompared direct targets | Bytes | Sole-component targets | Bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| abci | 1,092 | 37 | 43,200 | 16 | 19,105 |
| action-dispatch | 216 | 219 | 237,149 | 115 | 96,361 |
| action-wire | 1,447 | 310 | 377,250 | 219 | 261,772 |
| assets | 283 | 59 | 56,055 | 32 | 33,251 |
| bridge | 150 | 33 | 24,465 | 25 | 21,168 |
| consensus | 306 | 29 | 18,808 | 15 | 11,001 |
| constants | 57 | 0 | 0 | 0 | 0 |
| dex-registry | 363 | 117 | 62,553 | 59 | 19,441 |
| evm | 189 | 26 | 15,831 | 12 | 6,034 |
| evm-rpc | 25 | 20 | 15,592 | 13 | 9,314 |
| exchange | 293 | 70 | 85,818 | 49 | 68,014 |
| fees | 161 | 20 | 13,193 | 5 | 5,458 |
| foundation | 1,178 | 384 | 446,956 | 237 | 328,547 |
| info-api | 179 | 49 | 27,387 | 30 | 22,364 |
| l1-shared | 95 | 14 | 16,390 | 9 | 13,621 |
| node-runtime | 126 | 42 | 26,115 | 29 | 20,996 |
| orderbook | 453 | 108 | 122,598 | 56 | 47,485 |
| risk | 555 | 54 | 36,016 | 25 | 15,338 |
| serialization | 84 | 0 | 0 | 0 | 0 |
| staking | 428 | 40 | 20,066 | 18 | 8,886 |
| storage | 88 | 14 | 19,898 | 10 | 14,637 |
| transport | 99 | 12 | 8,298 | 6 | 5,526 |
| vaults | 145 | 20 | 30,949 | 12 | 23,634 |

A target reached from several components counts in the middle columns of each of them. `targets.json` lists every target with its caller-owner counts.

## Source-path classes of the targets (`paths.py`)

Each target is labelled by the panic `Location` file strings it references through `.data.rel.ro` slots with RELATIVE relocations. The label takes the first class present in this order: first-party (relative paths such as `l1/src`, `base/src`), vendored (`code_Mainnet/z_vendor/`, `.cargo`), fork (`z_forks/`), std (`/rustc/`).

| Callers | first-party-path | vendored-path | fork-path | std-path-only | no-location-path |
| --- | ---: | ---: | ---: | ---: | ---: |
| all targets | 134 | 404 | 10 | 171 | 870 |
| all sole-component targets | 69 | 267 | 8 | 119 | 529 |
| abci | 1 | 4 | 0 | 2 | 9 |
| action-dispatch | 23 | 1 | 0 | 8 | 83 |
| action-wire | 6 | 13 | 0 | 0 | 200 |
| assets | 2 | 25 | 0 | 0 | 5 |
| bridge | 2 | 5 | 0 | 0 | 18 |
| consensus | 2 | 1 | 3 | 4 | 5 |
| dex-registry | 1 | 24 | 0 | 0 | 34 |
| evm | 0 | 10 | 0 | 0 | 2 |
| evm-rpc | 5 | 0 | 0 | 1 | 7 |
| exchange | 3 | 44 | 0 | 2 | 0 |
| fees | 0 | 5 | 0 | 0 | 0 |
| foundation | 14 | 27 | 1 | 93 | 102 |
| info-api | 5 | 4 | 0 | 2 | 19 |
| l1-shared | 0 | 4 | 0 | 0 | 5 |
| node-runtime | 1 | 17 | 2 | 2 | 7 |
| orderbook | 3 | 35 | 0 | 4 | 14 |
| risk | 1 | 23 | 0 | 0 | 1 |
| staking | 0 | 15 | 0 | 0 | 3 |
| storage | 0 | 1 | 0 | 1 | 8 |
| transport | 0 | 0 | 2 | 0 | 4 |
| vaults | 0 | 9 | 0 | 0 | 3 |
| (several components or uncompared callers) | 65 | 137 | 2 | 52 | 341 |

- Of the 992 sole-component targets, only 69 reference a first-party source path. 267 reference vendored paths, 203 of them `z_vendor/serde_json` and 51 `z_vendor/rmp-serde` (`paths.json` lists every path). 529 reference no Location at all.
- Exchange: 44 of its 49 sole-component targets reference vendored paths and 3 reference first-party paths. Most of the direct closure of exchange into the residual is therefore serialization generics that the build instantiates for exchange types, not exchange source.
- Consequence for the denominators: whether such instantiations belong to a component scope or to the vendored-crates dependency must be settled in SCOPE before `total_function_windows` is set. Counting every sole-component target as first-party would overstate the scope of most components.
- Limits: a Location names the source of inlined code, so neither class proves ownership of the containing function; a function without a panic site has no label.

## Inference and limits

- Sole-component targets are **scope-closure candidates**, not owned functions. A single caller does not separate first-party source from a dependency generic instantiated for the types of that component. For exchange, the sole-component targets split by neighbour bracket as dependency:vendored-crates 33, first-party:action-wire 2, mixed-or-edge 14; most sit between vendored-crate windows.
- Indirect callers (vtables, function pointers, tail calls through registers) are not seen, so a target marked sole-component may have other callers, and residual code reached only indirectly is absent.
- Only one call level is followed. The closure of these targets into further uncompared code is the next step.
- constants and serialization have no direct call into the residual from their exact windows. That does not show their scope is complete.
- No comparison, ownership, denominator or gate is claimed.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-direct-call-closure/closure.py          # recompute and compare
python3 -B research/work-items/RE-001-node115-direct-call-closure/closure.py --write
python3 -B research/work-items/RE-001-node115-direct-call-closure/paths.py            # Location path classes
python3 -B -m pytest -q tests/test_direct_call_closure_115.py
```
