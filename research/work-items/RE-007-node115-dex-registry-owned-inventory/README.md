# RE-007 Node #115 `dex-registry` owned function/data inventory (`mapped` evidence)

- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `dex-registry` (Issue #3920)
- **Claim status:** observation for FDE extents, Location records, `lea` references and registry reconciliation;
  inference for caller ownership (stated per class below). Supports the `dex-registry` `mapped` review only.
  `total_function_windows` is not set, `identity` is unchanged, and `research/progress.json` is not edited.

## What this replaces

`RE-007-node115-dex-registry-closure` listed 373 FDEs that reference a `l1/src/dex_registry/*` panic `Location`
(1,177,785 B) as the component's mapped set. Almost all are callers that inline `PerpDexes::get`/`get_mut`,
`Clearinghouses::get`/`get_mut` or the zipped scan, so that list was a cross-reference heuristic, not an owned
inventory. This packet derives one closed-world inventory from the ELF and the byte-window registry.

## Result (derived by `verify.py` from the ELF bytes, `.eh_frame` and `research/byte-windows/*.json`)

| Set | FDEs | Bytes | Notes |
| --- | ---: | ---: | --- |
| Registered `dex-registry` windows | 527 | 444,099 | **all 527 are exact `.eh_frame` FDE extents**, none also registered by another component |
| &nbsp;&nbsp;first-party (`owned`) | 457 | 410,078 | equals the 457 windows / 410,078 B of `docs/PROGRESS.md` |
| &nbsp;&nbsp;`dependency-helper` | 70 | 34,021 | `vendored-crates` 31,557, `rust-alloc` 2,307, `rust-core` 157; library code called by the codecs |
| Location-referencing FDEs (closure) | 373 | 1,177,785 | re-derived independently, identical set to the closure packet |
| &nbsp;&nbsp;owned windows | 66 | 22,863 | 5 plain indexers, 2 name lookups, 3 by-asset, 2 account scans, 2 collection builders, 24 exchange/book projections and 28 further windows (batch-3 role `unresolved`) |
| &nbsp;&nbsp;`caller:other-first-party` | 165 | 856,992 | also reference another first-party component's `Location` (`catalogue.owner`); caller-owned inliners, excluded |
| &nbsp;&nbsp;`caller:registered-elsewhere` | 7 | 4,708 | exact window registered under another component, excluded |
| &nbsp;&nbsp;`unattributed` | 135 | 293,222 | only `dex_registry` (and sysroot/vendored) `Location`s, no registered owner |

The five `Location` structs (`0x6483e08`, `0x6483e20`, `0x648b978`, `0x648b990`, `0x648b9a8`) and the three
source paths are re-derived from `.rela.dyn`/`.data.rel.ro` and checked against the closure packet. The other 461
first-party-or-helper windows reference no `dex_registry` `Location` at all; they are owned by byte-match
evidence, which the Location heuristic could never see.

[inventory.tsv](inventory.tsv) has one row per FDE of the union (834 rows): extent, class, referenced dex
`Location`s, registered components, other first-party components, the batch-3 caller role and the window label.

## Honest limits

- `owned` means "exact registered `dex-registry` window", not a proof of the original source file. Dependency
  helpers are listed separately because they are not `dex_registry` source.
- **135 `unattributed` FDEs (293,222 B) are an open residual.** Their only first-party evidence is a
  `dex_registry` `Location`, which any caller that inlines an indexer carries. They are excluded from the owned
  set because no reconstructed `dex_registry` source reproduces them, **not** because they are proven
  caller-owned. Disposing of them (by byte match as owned code, or by caller evidence) remains required before
  the component's `total_function_windows` can be stated.
- References are `lea r64, [rip+disp]` only; register-indirect `Location` use and data-section references are not
  searched. No call-graph ownership or `.rodata` table inventory beyond the five `Location` records is claimed.

## Verification

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-owned-inventory/verify.py --self-test
python3 -B research/work-items/RE-007-node115-dex-registry-owned-inventory/verify.py --write   # regenerate
(cd research/work-items/RE-007-node115-dex-registry-owned-inventory && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_dex_registry_owned_inventory_115
```

`verify.py` re-derives `records.json` and `inventory.tsv` from the ELF and requires equality, pins the registry
windows it used (a later withdrawal fails; later additions are reported as not yet inventoried), and cross-checks
the closure packet and the batch-3 caller census. Nine negative controls are rejected: a flipped binary byte,
retargeted `lea` sites, a corrupted `.eh_frame` `pc_begin`, a dropped `Location` relocation, a window shifted by
one byte, a dropped window, an excluded row relabelled `owned`, an excluded row deleted and a tampered summary count
([offline.log](offline.log)).
