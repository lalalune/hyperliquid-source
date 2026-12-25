# RE-009 node #115: `storage` 4/4 identity-gate closure

- **Component:** `storage` (issue `#3910`).
- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Gate status:** Closes **`storage.gates.identity = true` (`4/4` gates complete)** in `research/progress.json`,
  bringing overall Node `#115` progress to **`72 / 92` gates (`3 / 23` complete: `constants`, `serialization`, `storage`)**.

## Change on 2026-12-25: 130 functions instead of 145

15 of the 145 functions belong to other modules (evidence: `RE-009-i3910-disputed-owners`) and are now registered there: seven under
`foundation`, eight under `abci`. `verify.py` lists them, requires each under its new owner, and runs the pillars on the remaining
**130 functions, 111,507 B**. All pillars pass, with the same call, GOT, data and dependency-unwind totals. Where the table below and
the scope note say 145 functions, 115,773 B and 414/423 data references (now 377/386), they describe the closure as first made. The owner of `0x2ddea30`, which stays
counted, is open.

## Six-Pillar Closure Summary

| Pillar | Status | Verified Result (`verify.py --self-test`) |
| --- | --- | --- |
| 1. Denominator & Scope | **145 / 145 (100.00%)** | All `145` counted functions in `RE-009-i3910-storage-function-inventory/inventory.tsv` and `RE-009-node115-storage-4of4-dec24-identity-ledger/ledger.tsv` are registered first-party under `storage` (`0` missing, `0` reassigned). |
| 2. Code Identity | **145 / 145 (100.00%)** | All `145` first-party `storage` windows equal `#115` `.text` in every byte (`115,773 / 115,773 B`, `0` byte differences, `0` normalized-only), with `145/145` exact `.eh_frame_hdr` FDE extents and `0` global VA overlaps across the byte-window registry. |
| 3. Call & GOT Closure | **349/349 direct, 118/118 GOT** | All `349/349` unique direct `.text` FDE call/jump targets registered (`0` unregistered), `1/1` `.plt` (`0x63f0a50`, `_Unwind_Resume`), and `118/118` `.got` slots accounted for (`0` unregistered `.text` targets). |
| 4. Data & Pointer Tables | **100.00% covered** | `199/199` audited `.rodata`/`.data.rel.ro` relocation refs covered (`0` uncovered); cross-checked with `RE-009-node115-storage-4of4-dec24-identity-ledger` (`414/423` in `research/data-windows.json` incl. `data-wave3`/`data-wave4` + `0x7cb39e` format descriptor) plus all `4/4` all-pointer `.data.rel.ro` tables (`0x6408c50`, `0x6479df0`, `0x648c7d0`, `0x64b1038`, `528 B`, `66` `R_X86_64_RELATIVE` entries) verified in both `RE-009-node115-agy-storage-data-wave4` and `RE-009-node115-storage-4of4-dec24-pointer-tables`. |
| 5. Unwind & Exceptions | **145/145 fp + 456/456 dep** | All `145/145` first-party `storage` functions and all `456/456` pinned `storage` dependency functions (`dep_unwind_vas.txt`: `455` in TSV unwind ledgers + `0x2a978d0` matched `212/212 B` in `RE-009-node115-i3910-point-unwind`) have verified `equal` unwind records. |
| 6. Progress & Tests | **4/4 gates (`identity: true`)** | `research/progress.json` records `storage` `4/4` (`145/145` raw-equal, `0` normalized-only); `verify.py` is scoped strictly to the pinned `145` first-party and `456` dependency VA subsets so future upstream `xcopy`/`dcopy` commits cannot break CI. |

## Scope Note

The `145`-function denominator matches `RE-009-i3910-storage-function-inventory/inventory.tsv`,
`RE-009-node115-storage-4of4-dec24-scope-reconciliation`, `RE-009-node115-storage-4of4-dec24-identity-ledger`, and
`research/progress.json`. Runtime-initialized `.data` cells (`0x64f0190`, `0x64f0198`, `0x64f01a8`, `0x64f01c0`,
`0x64f01d8`) are writable `OnceLock`/`LazyLock` state rather than read-only data windows.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-009-node115-agy-storage-identity-closure/verify.py --self-test
(cd research/work-items/RE-009-node115-agy-storage-identity-closure && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_storage_identity_closure_115 tests.test_storage_function_inventory_3910_115 tests.test_storage_4of4_dec24_identity_ledger_115 tests.test_storage_4of4_dec24_pointer_tables_115 tests.test_node115_catalogue -v
```
