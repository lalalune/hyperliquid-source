# RE-001: node #115 FDE residual ledger against the registered byte windows

- **Task:** RE-001 (#115 function map), audit issue #3929. Cross-component; no component allocation.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed.
- **Registry input:** `research/byte-windows.json` and its 39 shards at commit `669b7cdf0b489006f006c642555d26233e546a32` (registry SHA-256 `23574d7b91dcf2088865fedb1181b41a7e5c129947c5fa0435449f6bb0f57242`, taken over the top-level blob followed by one path-and-SHA-256 line per shard; for an unsharded registry it is the blob digest). The fields classify() reads from those windows (extent, owner, source.length; ids are dropped because classify() uses them only as a sort tie-break) are committed as registry-projection.tsv (plain text, start deltas in hex; not gzip, because *.gz is routed to Git LFS), so the verifier and tests run on a shallow clone. When the pinned commit is present, ledger.py and the test also check that the registry hashes to the recorded SHA-256 and that the projection is byte-identical to one rebuilt from it; on a shallow clone that cross-check is skipped and says so.
- **Bounded question:** which `.text` FDE extents have no aligned registered comparison, and how large is that residual?
- **Claim status:** the counts below are observations derived from the pinned bytes and the pinned registry. The neighbour attribution column is an inference for work selection only. No gate, ownership or denominator is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-fde-residual-ledger/ledger.py          # recompute and compare
python3 -B research/work-items/RE-001-node115-fde-residual-ledger/ledger.py --write --registry-commit <commit>
python3 -B -m pytest -q tests/test_fde_residual_ledger_115.py
```

`ledger.py` checks the artifact digest. It parses `.eh_frame` and `.eh_frame_hdr` with `tools/fde_extents.py` and classifies every `.text` FDE extent once. In --write mode the registry blob comes from git show COMMIT:research/byte-windows.json and the projection is rewritten; verify mode reads only the committed projection. Shards listed in the top-level file are read from the same commit in listed order. Python 3.12 standard library only. Runtime is about 3 s.

## Observations

Snapshot 2 (registry at `669b7cdf0`, sharded: top-level file plus 39 shards). Snapshot 1 (`6c7957404`, pre-sharding) is kept in Git history and in the Snapshot 1 columns below.

- 135,313 FDE records and 135,313 unwind-table entries are present. There are no duplicate starts, no zero-length extents and no nested extents. Together they cover 82,661,417 `.text` bytes (`text_fde_extent_bytes`).
- The registry holds 84,061 node115 windows. In 16 of them the source extent differs from the target extent (`source.length`); `tools/byte_progress.py` keeps these as unmatched extents with no aligned comparison. The other 84,045 windows are aligned.
- Each aligned window either equals one FDE extent exactly or lies outside every FDE. The 13 windows outside FDEs are the zstd and native-library windows, 62,925 bytes in total. No aligned window partly overlaps an FDE, starts at an FDE start with a different end, or spans several FDEs.

| Class | FDE extents | Bytes | Snapshot 1 extents | Snapshot 1 bytes |
| --- | ---: | ---: | ---: | ---: |
| exact aligned window | 84,032 | 32,596,450 | 78,888 | 30,157,886 |
| registered, extent mismatch only | 16 | 39,779 | 32 | 59,289 |
| **uncompared** | **51,265** | **50,025,188** | 56,393 | 52,444,242 |

- **Reconciliation with the generated catalogue:** 84,032 equals `unwind_starts.node115.compared_indexed_starts` in `research/catalogue/byte-coverage.json` at `669b7cdf0`. The aligned registry union is 32,659,375 bytes, which equals 32,596,450 + 62,925 and matches `totals.node115.bytes`.
- **Attribution of the exact windows:** 76,020 extents fall under dependency tags and 8,012 under first-party components (per-owner rows are in `summary.json`).
- **Residual:** the 51,265 uncompared extents are 60.5% of FDE-covered `.text` bytes. 30,218 of them carry an LSDA. Size distribution (≤ bytes): 16: 1,396 · 64: 2,554 · 256: 13,034 · 1 KiB: 22,724 · 4 KiB: 9,286 · 16 KiB: 2,160 · 64 KiB: 109 · larger: 2. The largest are still `0x3efb050` (77,663 B), `0x1d7f620` (77,343 B) and `0x2fd7260` (62,530 B).
- **Densest 1 MiB bands of uncompared bytes:** 0x4000000, 0x3a00000, 0x2000000, 0x5500000, 0x1e00000, 0x2100000, 0x1f00000, 0x1800000, 0x5600000 and 0x3000000. Each holds 0.88 to 1.05 MB. `residual.tsv` lists every extent.

## Inference (work selection only)

`residual.tsv` names an attribution only when the nearest exact windows on **both** sides have the same owner:

| Neighbour attribution | Extents | Bytes |
| --- | ---: | ---: |
| both dependency (same tag) | 30,473 | 32,101,948 |
| both first-party (same component) | 5,020 | 4,261,767 |
| mixed owners or no neighbour | 15,772 | 13,661,473 |

The first-party bracketed rows by component are in `summary.json` (largest: foundation 2,806, abci 635, action-wire 605, consensus 224, orderbook 159). Linker placement follows codegen units, so this is a lead, not ownership. A [later check](../RE-001-node115-neighbour-attribution-test/README.md) found the named component right in 78 of 195 functions reviewed, and 645 of 2,367 "dependency" functions to be first-party. Inlining, monomorphisation and ThinLTO can place first-party code between dependency bodies and the reverse.

## Consequences for the audit

- In `research/progress.json`, `total_function_windows` is null for all 23 components. This ledger is the complete pool from which those denominators must be drawn. A component identity gate cannot be decided until its members among the 51,265 uncompared extents (and the 16 extent mismatches) are assigned with caller/data evidence and compared, or explicitly excluded with evidence.
- The 8,012 first-party exact windows are a floor, not a denominator. At least the 5,020 first-party-bracketed residual extents need ownership review first.

## Limits

An FDE is an unwind range, not a proven function boundary. The census excludes code without unwind information (see `RE-001-fde-gap-classes`) and `.text` bytes outside FDEs. It ignores whether a compared window is raw-equal or only relocation-qualified, and it assigns no owner. No implementation, comparison or gate is claimed.
