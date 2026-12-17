# RE-001: node #115 FDE residual ledger against the registered byte windows

- **Task:** RE-001 (#115 function map), audit issue #3929. Cross-component; no component allocation.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed.
- **Registry input:** `research/byte-windows.json` at commit `6c795740431fd2af1748431bfb2860a3ea14dc79` (SHA-256 `4f76612e3c9d926525ebd841c49bef9d49ca93f119dfeb4296944db3cc9f48c3`). The fields classify() reads from those windows (extent, owner, source.length; ids are dropped because classify() uses them only as a sort tie-break) are committed as registry-projection.tsv (plain text, start deltas in hex; not gzip, because *.gz is routed to Git LFS), so the verifier and tests run on a shallow clone. When the pinned commit is present, ledger.py and the test also check that the blob hashes to the recorded SHA-256 and that the projection is byte-identical to one rebuilt from it; on a shallow clone that cross-check is skipped and says so.
- **Bounded question:** which `.text` FDE extents have no aligned registered comparison, and how large is that residual?
- **Claim status:** the counts below are observations derived from the pinned bytes and the pinned registry. The neighbour attribution column is an inference for work selection only. No gate, ownership or denominator is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-fde-residual-ledger/ledger.py          # recompute and compare
python3 -B research/work-items/RE-001-node115-fde-residual-ledger/ledger.py --write --registry-commit <commit>
python3 -B -m pytest -q tests/test_fde_residual_ledger_115.py
```

`ledger.py` checks the artifact digest. It parses `.eh_frame` and `.eh_frame_hdr` with `tools/fde_extents.py` and classifies every `.text` FDE extent once. In --write mode the registry blob comes from git show COMMIT:research/byte-windows.json and the projection is rewritten; verify mode reads only the committed projection. Write mode reads the top-level file only; since registry sharding a new run would need byte_progress.load_registry. Python 3.12 standard library only. Runtime is about 3 s.

## Observations

- 135,313 FDE records and 135,313 unwind-table entries are present. There are no duplicate starts, no zero-length extents and no nested extents. Together they cover 82,661,417 `.text` bytes (`text_fde_extent_bytes`).
- The registry holds 78,933 node115 windows. In 32 of them the source extent differs from the target extent (`source.length`); `tools/byte_progress.py` keeps these as unmatched extents with no aligned comparison. The other 78,901 windows are aligned.
- Each aligned window either equals one FDE extent exactly or lies outside every FDE. The 13 windows outside FDEs are the zstd and native-library windows, 62,925 bytes in total. No aligned window partly overlaps an FDE, starts at an FDE start with a different end, or spans several FDEs.

| Class | FDE extents | Bytes |
| --- | ---: | ---: |
| exact aligned window | 78,888 | 30,157,886 |
| registered, extent mismatch only | 32 | 59,289 |
| **uncompared** | **56,393** | **52,444,242** |

- **Reconciliation with the generated catalogue:** 78,888 equals `unwind_starts.compared_indexed_starts` in `research/catalogue/byte-coverage.json` at the same commit. The aligned registry union is 30,220,811 bytes, which equals 30,157,886 + 62,925 and matches `totals.node115.bytes`.
- **Attribution of the exact windows:** 73,551 extents fall under dependency tags and 5,337 under first-party components (per-owner rows are in `summary.json`).
- **Residual:** the 56,393 uncompared extents are 63.4% of FDE-covered `.text` bytes. 32,171 of them carry an LSDA. Size distribution (≤ bytes): 16: 1,410 · 64: 3,044 · 256: 15,146 · 1 KiB: 24,831 · 4 KiB: 9,663 · 16 KiB: 2,187 · 64 KiB: 110 · larger: 2. The largest are `0x3efb050` (77,663 B), `0x1d7f620` (77,343 B) and `0x2fd7260` (62,530 B).
- **Densest 1 MiB bands of uncompared bytes:** 0x4000000, 0x3a00000, 0x5500000, 0x2000000, 0x2100000, 0x1e00000, 0x3c00000, 0x2d00000, 0x5900000 and 0x3000000. Each holds 0.92 to 1.05 MB. `residual.tsv` lists every extent.

## Inference (work selection only)

`residual.tsv` names an attribution only when the nearest exact windows on **both** sides have the same owner:

| Neighbour attribution | Extents | Bytes |
| --- | ---: | ---: |
| both dependency (same tag) | 36,076 | 36,174,594 |
| both first-party (same component) | 2,045 | 1,769,932 |
| mixed owners or no neighbour | 18,272 | 14,499,716 |

Linker placement follows codegen units, so this is a lead, not ownership. A [later check](../RE-001-node115-neighbour-attribution-test/README.md) found the named component right in 78 of 195 functions reviewed since, and 645 of 2,367 "dependency" functions to be first-party. Inlining, monomorphisation and ThinLTO can place first-party code between dependency bodies and the reverse.

## Consequences for the audit

- In `research/progress.json`, `total_function_windows` is null for all 23 components. This ledger is the complete pool from which those denominators must be drawn. A component's identity gate cannot be decided until its members among the 56,393 uncompared extents (and the 32 extent mismatches) are assigned with caller/data evidence and compared, or explicitly excluded with evidence.
- The 5,337 first-party exact windows are a floor, not a denominator. At least the 2,045 first-party-bracketed residual extents need ownership review first.

## Limits

An FDE is an unwind range, not a proven function boundary. The census excludes code without unwind information (see `RE-001-fde-gap-classes`) and `.text` bytes outside FDEs. It ignores whether a compared window is raw-equal or only relocation-qualified, and it assigns no owner. No implementation, comparison or gate is claimed.
