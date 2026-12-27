# RE-004 #3913 node #115: 6-pillar identity-gate closure for component `fees` (4/4)

> **2026-12-26: the identity gate is open again.** The checks below hold for the pinned list, but the list is not the whole component: 11 functions that the ownership rules give to fees are not on it (all raw-equal, registered
> elsewhere), 24 functions on it belong to other owners, and the owner of `0x3c10000` is undecided.
> See [RE-001-node115-identity-gate-scopes](../RE-001-node115-identity-gate-scopes/README.md). Where the text below says 4/4, closed or complete scope, it describes the state before. `verify.py` and `records.json` now expect
> the open gate; their measurements are unchanged.

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `fees` -> **4/4 (`gates.identity: true`)**.

## Six-Pillar Closure Summary

| Pillar | Result |
| --- | --- |
| 1. Denominator & scope | **488/488** counted `fees.tsv` functions (`728,731 B`; `486` first-party + `2` `fees/vendored-crates` field-writers `0x3d2c1d0`, `0x5671f40`), **0** open in `to-match.tsv` |
| 2. Code identity | **488/488 (100.00%)** raw-equal (`728,731 B`), **0** relocation-only, **488/488** exact `.eh_frame_hdr` FDE extents, **0** global code-window overlaps |
| 3. Call & GOT closure | **1373** direct `.text` targets + **70** GOT `.text` targets registered (**0** unregistered); `.plt` target `0x63f0a50` (`_Unwind_Resume`) accounted |
| 4. Data & vtable closure | **1018/1018 (100.00%)** distinct data references covered (`.rodata` 769, `.data.rel.ro` 241, `.data` 8; **0** uncovered via `RE-004-node115-agy-fees-data-closure`), **65** vtable `.text` slots registered (**0** unregistered) |
| 5. Unwind & exception tables | **488/488 (100.00%)** counted (`481` equal, `7` padding) + **84/84 (100.00%)** `fees`-dep (`83` equal, `1` padding) verified via `tools/unwind_registry.py` (**0** missing via `RE-002-i11364-unwind-sweep-agy-fees-closure`) |
| 6. Progress gate | `research/progress.json` `fees` updated to **4/4 (`identity: true`)**, `488/488/0` |

## Verification
```bash
python3 -B research/work-items/RE-004-node115-agy-fees-identity-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_fees_identity_closure_115.py tests/test_node115_catalogue.py tests/test_fees_binary_inventory_115.py tests/test_fees_unwind_115.py
```
