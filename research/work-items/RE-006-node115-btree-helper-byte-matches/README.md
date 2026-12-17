# RE-006: relocation-consistent byte matches for node #115 BTreeMap helper bodies

- Component ID: `orderbook` (RE-006); generic `alloc::collections::btree` instances whose callers span orderbook, exchange (RE-010) and staking/borrow-lend (RE-007)
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps`
- Claim status: observation (bytes, FDE extents, relocation consistency); unresolved (semantic identity of masked callees and data)
- Scope: every outlined `alloc::collections::btree` function of at least 64 B (other than `search_tree`, covered by
  `RE-006-node115-btree-search-byte-matches`) that the probe `main.rs` emits, matched against every node #115 FDE of
  the same `pc_range`. `main.rs` is byte-identical to the sibling packet probe.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-btree-helper-byte-matches/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_btree_helper_byte_matches_115 -v
(cd research/work-items/RE-006-node115-btree-helper-byte-matches && sha256sum -c MANIFEST.sha256)
```

The verifier builds the probe once, buckets all node #115 FDEs by `pc_range` (read from `.eh_frame_hdr` and
`.eh_frame`), and accepts a window only when (1) every byte outside the 4-byte relocation fields equals the
compiled body and (2) the relocation is consistent: the value S = disp + P - A recovered from the target is the
same for every use of one compiled symbol in that window. No other normalization is applied. `--self-test` flips
one target byte and requires that window to drop out. Records are deterministic across rebuilds.

## Results (observed)

| Compiled function | Windows | Bodies |
| --- | ---: | ---: |
| `BalancingContext::bulk_steal_left` | 16 | 6 |
| `BalancingContext::bulk_steal_right` | 12 | 6 |
| `Handle::remove_leaf_kv` (`btree::remove`) | 15 | 6 |
| `BTreeMap::get` (raw-equal, no relocations, `0x39005c0`) | 1 | 1 |
| **Total** | **44 windows, 35,008 B** | **19** |

- 1 raw-equal window (125 B), 43 relocation-masked windows; 1,872 masked bytes (5.3%) are relocation fields only.
- Twin windows (one compiled body, several node #115 copies in different codegen units) are recorded per window
  with `twin_windows` and `twin_target_variants`; twins may call different copies of the same callee.
- `resolved_targets` lists the node #115 values recovered for each window relocations (callees such as
  memmove or panic helpers, and Location data). Their semantic identity is not asserted here.

## Limitations

- Masked windows are normalized matches, not raw identity: relocation targets are consistent but not yet
  proven to be the same functions and data the probe references.
- Value types are size/alignment witnesses (see the sibling packet); helpers that the probe layouts do not emit
  (for example insert_recursing, split, merge_tracking_child) are not covered.
- These are generic container instances; count them once project-wide. No `research/progress.json` gate or
  counter change is requested.

Next question: which node #115 BTreeMap insert/split/merge helpers for these layouts compile from a probe that
also inserts enough keys to split nodes, and do their relocation targets resolve to the panic Location records
for alloc/src/collections/btree/node.rs?

## Registry overlap (note, 2026-12-17)

Checked by `research/work-items/RE-006-node115-btree-registry-overlap/overlap.py`: all 44 windows
(35,008 B) were already registered in `research/byte-windows.json` with the same extents (36 of them
with a source body hash equal to the target). This packet adds 0 new bytes; it corroborates
foundation-owned std monomorphizations and is not first-party orderbook coverage.
