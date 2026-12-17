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
python3 -B research/work-items/RE-001-node115-direct-call-closure/levels.py           # multi-level exclusive closure
python3 -B -m pytest -q tests/test_direct_call_closure_115.py
```

## Multi-level exclusive closure (`levels.py`)

**Bounded question:** after following direct calls past the first level, how many uncompared FDE extents can be reached *only* from code of one component, and what source paths do they reference?

**Rule.** The seeds of component C are its aligned exact first-party windows that start an FDE. An uncompared extent of `residual.tsv` joins C when (a) a seed or an earlier member decodes a direct `call`/`jmp rel32` to it, and (b) every raw E8/E9 rel32 site in `.text` that reaches it lies in an FDE, is an instruction boundary of that FDE, and that FDE is a seed of C, an earlier member, or the extent itself (self-recursion; at least one other caller is still required). A site outside every FDE, or in an FDE that C does not own, blocks the extent. The rule runs to a fixpoint. Level *n* is the pass that admitted the extent. Level 1 contains all 992 sole-component targets of `closure.py`, plus 18 extents whose other callers were admitted earlier in the same pass. Labels use the same `.data.rel.ro` Location-path classes as `paths.py`.

### Observations

4,051 uncompared extents (3,541,132 B, about 7% of the 50,025,188 B uncompared residual) are exclusive to one component under this rule. No extent is admitted to two components (the script exits if one is).

| Component | Seeds | Level-1 extents | Exclusive extents | Bytes | Max level | first-party-path | vendored-path | fork-path | std-path-only | no-location-path |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| abci | 1,092 | 18 | 953 | 728,215 | 11 | 1 | 188 | 0 | 4 | 760 |
| action-dispatch | 216 | 126 | 462 | 484,744 | 11 | 107 | 32 | 0 | 21 | 302 |
| action-wire | 1,447 | 219 | 762 | 561,046 | 11 | 15 | 166 | 0 | 0 | 581 |
| assets | 283 | 32 | 62 | 55,198 | 3 | 2 | 44 | 0 | 0 | 16 |
| bridge | 150 | 25 | 79 | 72,489 | 5 | 3 | 18 | 0 | 3 | 55 |
| consensus | 306 | 15 | 42 | 27,829 | 5 | 3 | 4 | 6 | 8 | 21 |
| constants | 57 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dex-registry | 363 | 59 | 124 | 91,080 | 4 | 1 | 59 | 0 | 5 | 59 |
| evm | 189 | 15 | 46 | 31,513 | 5 | 0 | 44 | 0 | 0 | 2 |
| evm-rpc | 25 | 13 | 33 | 26,403 | 5 | 6 | 2 | 0 | 1 | 24 |
| exchange | 293 | 49 | 166 | 181,480 | 10 | 3 | 129 | 0 | 3 | 31 |
| fees | 161 | 5 | 20 | 19,958 | 5 | 0 | 20 | 0 | 0 | 0 |
| foundation | 1,178 | 239 | 828 | 837,633 | 10 | 68 | 83 | 10 | 138 | 529 |
| info-api | 179 | 30 | 106 | 77,911 | 5 | 5 | 25 | 0 | 5 | 71 |
| l1-shared | 95 | 9 | 11 | 14,686 | 2 | 0 | 5 | 0 | 0 | 6 |
| node-runtime | 126 | 29 | 44 | 30,752 | 7 | 2 | 20 | 2 | 3 | 17 |
| orderbook | 453 | 56 | 161 | 152,205 | 5 | 3 | 115 | 0 | 4 | 39 |
| risk | 555 | 25 | 50 | 52,133 | 7 | 1 | 45 | 0 | 1 | 3 |
| serialization | 84 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| staking | 428 | 18 | 33 | 26,481 | 4 | 0 | 25 | 0 | 0 | 8 |
| storage | 88 | 10 | 13 | 17,382 | 2 | 0 | 2 | 0 | 1 | 10 |
| transport | 99 | 6 | 35 | 22,495 | 3 | 0 | 1 | 14 | 1 | 19 |
| vaults | 145 | 12 | 21 | 29,499 | 2 | 0 | 12 | 0 | 0 | 9 |
| **all** | | 1,010 | 4,051 | 3,541,132 | | 220 | 1,039 | 32 | 198 | 2,562 |

| Location label (all components) | Extents | Bytes |
| --- | ---: | ---: |
| first-party-path | 220 | 502,417 |
| vendored-path | 1,039 | 1,248,886 |
| fork-path | 32 | 20,756 |
| std-path-only | 198 | 356,454 |
| no-location-path | 2,562 | 1,412,619 |

Exchange, the component with the smallest bracketed residual, reaches 166 exclusive extents (181,480 B) over 10 levels. Per level, extents / bytes: 1: 49 / 68,014; 2: 54 / 53,313; 3: 20 / 14,101; 4: 15 / 12,659; 5: 10 / 12,740; 6: 5 / 4,930; 7: 3 / 1,271; 8: 4 / 7,163; 9: 2 / 2,352; 10: 4 / 4,937. By label: 129 vendored-path (151,313 B; 119 of them reference serde_json and 10 rmp-serde), 31 no-location-path, 3 std-path-only, and 3 first-party-path (9,801 B).

Cross-check (`offline.log`): `objdump -d` over the whole `.text` (0x1419300-0x63f0a00) finds exactly one direct call to the level-10 member 0x420a0d0, at 0x448afdc. That site lies in the level-9 exchange member 0x448ae20 (1,384 B). Likewise, the only call to 0x5aef7f0 is at 0x5aef616, inside the level-9 member 0x5aef3a0.

### Inferences

- Most of what component code alone reaches in the uncompared residual is monomorphized dependency code: 1,039 extents carry vendored paths, against 220 that carry first-party paths. For exchange, 78% of the exclusive extents are serde_json/rmp-serde instantiations. A `total_function_windows` denominator for a component has to say whether generics instantiated only for that component count toward it. This packet does not decide that.
- A component with zero exclusive extents (constants, serialization) is not closed by that fact alone. Its windows may make no direct calls into the residual, or every callee may be shared.

### Unknowns and limits

- Indirect callers (vtables, function pointers, register tail calls) are invisible. An exclusive extent may still be reached from elsewhere.
- Raw E8/E9 matches that are not instruction boundaries are ignored, as in `closure.py`. Mutually recursive residual pairs with no other path are not admitted, so the rule leaves extents out rather than over-admitting.
- Location labels come from string references only. 2,562 extents reference no `.rs` path.
- No window, denominator or gate is changed.
