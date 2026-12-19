# RE-015 #3921: what node #115 answers for perpCategories and perpConciseAnnotations

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `790858f271` plus
  `RE-015-i3921-token-concise-annotations-115` (same branch). This packet imports the machine,
  allocator, registry model and annotation layout of `RE-015-i3921-perp-annotation-115/replay.py`
  (which imports `RE-015-i3921-dex-refusal-115/replay.py`). No reference source for the node code.
- Claim status: observation for the reader results and the reply status and body bytes
  (interpreted from #115 by `replay.py`); observation for the info-api comparison. The registry
  and store contents are a model (see limits).
- Scope included: requests 44 (`perpCategories`) and 45 (`perpConciseAnnotations`): the readers
  `0x2cf9fd0` (FDE `0x2cf9fd0..0x2cfa1d2`, 514 B) and `0x2cfa1e0` (FDE `0x2cfa1e0..0x2cfa3e2`,
  514 B), each run with everything it reaches: the collectors `0x2375e90` / `0x237eb90`, the
  per-DEX iterators `0x22b45c0` / `0x22b5990` (with the B-tree range iterator `0x238c900` and,
  for the concise form, the concise copy `0x2f05140` via GOT `0x64e4dd8`), the small sorts
  `0x26d25e0` / `0x26d1af0`, the large sorts `0x4f3b300` / `0x4f36980` (GOT `0x64e7fa8` /
  `0x64e7fb0`), the reductions `0x231ab80` / `0x2319d50`, the VecDeque builders `0x24d8c60` /
  `0x24d1b80` and the BTreeMap builders `0x23b3ed0` / `0x23b71a0`; then the reply selector
  `0x2f00c30` with reply tags 0x2e and 0x2f (service `0x2974812`, `0x297511a`). info-api change:
  `perpCategories` reads the categories of `perp_annotations`; the separate `perp_categories`
  map of `InfoStateSnapshot` is removed.
- Scope excluded: the request closures (`0x2a3f080`, `0x2a46780`) and the futures around them
  (anchored in `RE-015-node115-info-api-query-map`), what the length-mismatch call `0x4524e40`
  does, how the store and the registry are filled, byte identity, and every progress gate. No
  byte window is registered.

## Why

`RE-015-i3921-perp-annotation-115` named these two readers as its next question: they walk the
same store and registry as `perpAnnotation`. `RE-015-node115-perp-category-projection` read the
category reader statically (zip, PDI split, sort, reduction) but did not run it, and left the
order of equal names under the large sort open. info-api answered `perpCategories` from its own
`perp_categories` map, independent of the annotations, so it could list a category for a coin
that has no annotation (its own router test did: ETH).

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-perp-categories-115
python3 "$p/verify.py"      # re-runs replay.py from #115 (about 13 s), then the info-api test
bash "$p/controls.sh"       # four source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` runs code from the pinned ELF through `tools/x86_115.py`; the ELF is read as data and
never executed. Served: jemalloc `malloc`/`realloc`/`sdallocx`, libc `mem*`, `bcmp` and `memcmp`
(GOT `0x64dfb50`; a zero length reads nothing, since an empty name's pointer is 1). The call
through GOT `0x64e4ea8` (`0x4524e40`, code 5, location `l1/src/dex_registry/dex_registry.rs:37:48`
at `0x648b978`) is a recording stub. B-tree nodes carry parent links (`+0x4d0`, index u16
`+0x530`), which the range iterator `0x238c900` follows. Its stdout is `observations.txt`; it
writes `vectors.tsv` (22 rows: 11 states x 2 requests) and `inputs.tsv` (the states' store
entries, strings hex-encoded).

## Evidence

All addresses are static VAs; instruction bytes are in `observations.txt`.

1. Both readers: compare the store count (`+0x4640`) with the registry count (`+0x1340`); if they
   differ, call `0x4524e40` with code 5 and continue. Then zip store row i (0x200 bytes from
   `+0x4638`) with registry row i (0x510 bytes from `+0x1338`) up to the shorter count
   (`cmovb` at `0x2cfa038` / `0x2cfa248`), collect, sort from 2 rows (small sort below 21 rows,
   large sort above), merge equal coins, and store up to 64 rows as a VecDeque, more as a
   BTreeMap. The two readers differ only in the row type (0x30 vs 0x60 bytes) and their callees.
2. Iterators: per store entry (VecDeque slices or B-tree, 0x78-byte entries with the u64 asset
   first), the coin is the registry row's perp name at index `asset % 10000` when
   `asset / 10000` equals the row's DEX index (`+0x50`) and the index is below the name count
   (`0x22b4675`/`0x22b4685`, `0x22b5a43`/`0x22b5a53`); otherwise the coin is empty. The category
   row is (coin, annotation category); the concise row is (coin, concise copy).
3. Run results over 11 states (rows, store form, reply 200, bodies in `vectors.tsv`; the model
   in `replay.py` reproduces every row count and body):
   - rows are sorted by coin bytes; of equal coins the last collected is kept: two DEXs listing
     `BTC` answer the second DEX's annotation; five unresolved assets in a 30-entry store
     (large sort) answer one empty-coin row with the last one's annotation; three unresolved in
     a small store likewise;
   - a store shorter or longer than the registry: only the paired rows are answered, and
     `0x4524e40` is called once;
   - 30 and 64 rows: large sort, VecDeque; 65 rows: BTreeMap; an empty store answers `[]`;
   - the category is the annotation's own category field, empty ones included; the concise form
     equals `tokenConciseAnnotations`' (`displayName` left out only when absent, `keywords` when
     empty, never the description). Escaping: `"` `\` `\n` `\t` escaped, U+0001 as `\u0001`,
     non-ASCII written raw.

Mutation controls (`observations.txt`): both readers' zip `cmovb`, sort threshold and
VecDeque/BTreeMap threshold, and both iterators' DEX-index and perp-index tests (10 patches);
each changes the vectors or fails the run.

## Comparison with info-api

`src/info-api/tests/perp_categories_115.rs` reads `inputs.tsv` and `vectors.tsv`. For each state
it inserts the paired store entries into `perp_annotations` in store order (a later entry for the
same coin replaces an earlier one), then posts both requests: status and body equal the #115
bytes on 18/18 vectors (9 states x 2). The two states with an unresolved asset (4 vectors) are
counted, not compared: #115 writes the empty coin there, which info-api's coin-keyed map does not
model. Before the handler change, `perpCategories` read only the separate `perp_categories` map,
which these snapshots leave empty, so it would answer `[]` where #115 answers 8 non-empty bodies. A second test checks that a coin with an annotation is listed
and an empty state answers `[]`. The router test `all_32_extended_variants_emit_node115_wire_schemas`
now expects `[["BTC","crypto"]]` for `perpCategories`: ETH has a category in the old fixture but
no annotation, so #115 would not list it.

`controls.sh` applies four source faults: categories from the description, categories in
descending order, empty categories skipped, an empty `displayName` left out of the concise form.
Each fails the test.

## Unknown and limits

- The registry and store are modelled (four DEX rows with main DEX niche, perp names at row
  +8/+0x10, DEX index at +0x50; store maps as in `RE-015-i3921-perp-annotation-115`); how they
  are filled is not traced. Unresolved assets and a store whose length differs from the
  registry's are states a well-formed node may never reach.
- What `0x4524e40` records (code 5, `dex_registry.rs:37:48`) is not interpreted.
- The B-tree stores tried are height 0 and 1 with one key per node.
- No gate change requested.

Next question: the remaining unvalidated reply arms of `0x2f00c30`, batching siblings whose
reader harness is shared.
