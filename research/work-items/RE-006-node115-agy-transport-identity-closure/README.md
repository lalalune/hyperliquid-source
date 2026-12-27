# RE-006 node #115: `transport` 4/4 identity-gate closure

> **2026-12-26: the identity gate is open again.** The checks below hold for the pinned list, but the list is not the whole component: 32 functions that the ownership rules give to transport are not on it, 28 of them not raw-equal
> (31 of the 32 depend on the type `NodeIp`, whose owner is not proved), and 33 functions on it belong to foundation.
> See [RE-001-node115-identity-gate-scopes](../RE-001-node115-identity-gate-scopes/README.md). Where the text below says 4/4, closed or complete scope, it describes the state before. `verify.py` and `records.json` now expect
> the open gate; their measurements are unchanged.

- **Component:** `transport` (issue `#3911`).
- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Gate status:** Closes **`transport.gates.identity = true` (`4/4` gates complete)** in `research/progress.json`.

## Six-Pillar Closure Summary

| Pillar | Status | Verified Result (`verify.py --self-test`) |
| --- | --- | --- |
| 1. Denominator & Scope | **238 / 238 (100.00%)** | All `238` counted functions in `RE-012-i3911-transport-binary-inventory/transport.tsv`, `RE-006-node115-transport-4of4-dec24-identity-ledger/ledger.tsv`, and `RE-012-i3911-transport-identity-closure/functions.tsv` are registered first-party under `transport` (`0` missing, `0` reassigned). |
| 2. Code Identity & Clean Builds | **238 / 238 (100.00%)** | All `238` first-party `transport` windows equal `#115` `.text` in every byte (`148,917 / 148,917 B`, `0` byte diffs, `0` normalized-only), with `238/238` exact `.eh_frame_hdr` FDE extents and `0` global VA overlaps. All 16 previously flagged builds now have unmodified-library plain-rustc builds (`RE-006-node115-transport-4of4-dec24-{channel-constructors,peer-ip-serializer,greeting-decoder,lz4-release}`). |
| 3. Call & GOT Closure | **616/616 fn, 8/8 imports, 106/106 GOT** | All `464/464` direct `E8` `.text` targets and all `616/616` function destinations from `destinations.tsv` are registered in `byte-windows`, `8/8` named imports, `1/1` `.plt` (`0x63f0a50`), and `106/106` `.got` slots accounted for (`0` unregistered `.text` targets). |
| 4. Data & Pointer Tables | **472/473 data + 0x64c6ef8 + 0x64ffe50** | All `472` non-all-pointer `.rodata`/`.data.rel.ro`/`.data` destinations covered in `research/data-windows.json`; `0x64ffe50` verified in `#115` `.bss`; sole pointer-only vtable `0x64c6ef8` (`32 B`, 4 `R_X86_64_RELATIVE` entries `0x5cfdce0`, `0x5cfd8c0`, `0x5cfd600`, `0x5cfd5e0` — all registered `.text` FDEs) verified in `#115` `.rela.dyn` and `RE-006-node115-transport-4of4-dec24-data-wave8/records.json`. |
| 5. Unwind & Exceptions | **238/238 fp + 305/305 dep** | All `238/238` first-party `transport` windows are `equal` and all `305/305` pinned `transport` dependency windows (`dep_unwind_vas.txt`) are verified (`303 equal` + `2 padding` at `0x477d970`, `0x4782260`, `0` missing) via `tools/unwind_registry.py`. |
| 6. Progress & Tests | **4/4 gates (`identity: true`)** | `research/progress.json` records `transport` `4/4` (`238/238` raw-equal, `0` normalized-only); `verify.py` is scoped strictly to the pinned `238` first-party and `305` dependency VA subsets so future upstream `xcopy`/`dcopy` commits cannot break CI. |

## Recorded Provenance Notes

- All 16 functions that previously required edited library sources or custom pass pipelines in
  `RE-012-i3911-transport-identity-closure` have since been rebuilt from unmodified libraries without custom passes in
  `RE-006-node115-transport-4of4-dec24-channel-constructors` (11 Tokio 1.53.1 channel constructors),
  `RE-006-node115-transport-4of4-dec24-peer-ip-serializer` (`0x26a71c0`/`0x5a2ff40`, unmodified `serde_core 1.0.229`),
  `RE-006-node115-transport-4of4-dec24-greeting-decoder` (`0x2ce1590`, plain rustc), and
  `RE-006-node115-transport-4of4-dec24-lz4-release` (`0x2b7a290`/`0x5ab5be0`, unmodified `lz4_flex 0.11.6`).
- 32 panic `Location` objects were compiled by standalone probes and 44 operands point to 7 statics whose initializers
  are matched individually in separate packets (`statics.tsv` in `RE-012-i3911-transport-identity-closure`).

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-006-node115-agy-transport-identity-closure/verify.py --self-test
(cd research/work-items/RE-006-node115-agy-transport-identity-closure && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_transport_identity_closure_115 tests.test_transport_function_inventory_115 tests.test_transport_binary_inventory_115 tests.test_transport_4of4_dec24_identity_ledger_115 -v
```
