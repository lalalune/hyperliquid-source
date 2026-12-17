# RE-009 (#3910): rust-rocksdb 0.21.0 crate census, partial

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14).

This packet registers **8 new byte windows, 2,262 B** (1,890 B raw-equal, every
window relocation-qualified). They are library-version matches of the published
`rocksdb` 0.21.0 crate (Apache-2.0) and its drop glue, tagged
`dependency: vendored-crates`, `component: storage`. They are not node-specific
storage glue. It is a partial step toward the storage identity gate and does
not close it.

## Observations (from `offline.log`)

| Target extent | Bytes | Raw-equal | Rebuilt symbol |
| --- | ---: | ---: | --- |
| 0x2455f90-0x24560b4 | 292 | 252 | `rocksdb::ffi_util::to_cpath` (instantiation A) |
| 0x24560c0-0x24561d9 | 281 | 241 | `rocksdb::ffi_util::to_cpath` (instantiation B) |
| 0x24561e0-0x2456304 | 292 | 252 | `rocksdb::ffi_util::to_cpath` (instantiation C) |
| 0x2a0e680-0x2a0e7f2 | 370 | 298 | `DBCommon<T, DBWithThreadModeInner>::write` |
| 0x2a98450-0x2a9856d | 285 | 226 | `drop_in_place<DBCommon<SingleThreaded, DBWithThreadModeInner>>` |
| 0x2c869b0-0x2c86acd | 285 | 226 | same drop glue, second copy |
| 0x5a3e6f0-0x5a3e80d | 285 | 238 | same drop glue, third copy |
| 0x5c3f100-0x5c3f1ac | 172 | 157 | `drop_in_place<DedupSortedIter<String, ColumnFamily, IntoIter<(String, ColumnFamily)>>>` |

- Every window is a complete `.eh_frame` FDE in `.text` of exactly the rebuilt
  function size. The non-relocation bytes are equal and the relocation fields
  are masked by `tools/byte_progress.py` `compare`.
- `DBCommon::write` at 0x2a0e680 references the target panic Location
  `z_vendor/rocksdb/src/db_options.rs:3195`. In the published 0.21.0 source that
  line is the `assert!` in `impl Default for WriteOptions`, which is inlined into
  `write`. This pins the vendored crate's line layout to 0.21.0.
- Relocation bindings: 98 PC-relative fields were resolved to target
  destinations. 78 are *consistent* (one destination per symbol across the
  census, for example `_rjem_sdallocx` GOT 0x64df4a0 and `rocksdb_close` GOT
  0x64e20f8 in all three DBCommon drop copies). 12 are *local-copy*: the symbol
  has several destinations, and the generator checked that each one is an exact
  FDE whose bytes relocation-match the rebuilt body of that callee. Examples are
  the per-CGU BTreeMap drop and OptionsMustOutliveDB drop copies called from the
  three DBCommon drops. The remaining 8 are *section-local* (calls to unnamed
  local symbols) and are masked only.
- The census excludes, before matching, any FDE that overlaps a registered
  window or a work-item interval. Rocksdb functions that are already registered,
  such as `property_value_impl` 0x16971b0, `create_checkpoint` 0x1696e00, the
  path conversion 0x457d4d0 and the other eight `OptionsMustOutliveDB` drop
  copies, add no credit here. The ninth copy, 0x5a51180 (161 B), also matches,
  but record 1173 of `RE-002-node115-deps-wave-copies/comparison.json` already
  places it as a `rust-core` body, so this census excludes it. A first version
  of this packet, generated on an older tree, registered it in commit
  286592ca9; this revision removes that window.

## Method

`harness/` is a standalone bin crate that depends on `rocksdb = "=0.21.0"` and
`tikv-jemallocator = "=0.6.0"` (global allocator), with `lto = "thin"` and
`overflow-checks = true`. It uses no unsafe code. It exercises open, open_cf,
open_cf_descriptors, checkpoints, properties, write batches, get, get_pinned,
iterators, flush, compaction, options setters, read-only and secondary opens,
SST ingestion and the backup engine. `check.sh` builds it with
`-C save-temps` into a fresh directory under `work/`, and `census.py --generate`
matches every post-ThinLTO native function attributed to rocksdb against
same-size `.text` FDEs. The gates are adapted from the
RE-002 alloy-trie census:

- at least 48 bytes and 36 unmasked bytes;
- relocation-qualified comparison;
- no first-party Location.

This census adds the binding gate described above. `census.py --verify`
re-derives everything from the committed `bodies.bin`, `census.json` and the
target.

Register with `python3 tools/register_census_delta.py research/work-items/RE-009-i3910-rocksdb-crate-census`.

## Negative results

- The wider API calls in the harness (merge operator, SST writer, backup engine,
  secondary or read-only open, multi_get, snapshots) produced no additional
  window of at least 48 B. Most rocksdb wrappers are inlined into node callers
  under ThinLTO, so they are not standalone FDEs.
- The 31 B `drop_in_place<Option<BlockBasedOptionsMustOutliveDB>>` shim and
  20 B `<rocksdb::Error as Display>::fmt` shims match at many sites. They are
  below the 48 B gate and are not registered, because a masked match that short
  does not identify a function.

## Inferences

- At least three distinct `to_cpath<P>` instantiations sit next to each other
  at 0x2455f90 to 0x2456304, so the node passes three different `AsRef<Path>`
  argument types to rocksdb path APIs in one CGU. The concrete `P` types are not
  identified.
- The three DBCommon drop copies are per-CGU duplicates of one drop glue body,
  consistent with ThinLTO local copies.

## Unknowns

- Which node callers own each window, and the concrete `P` of each `to_cpath`.
- Rocksdb code inlined into node functions (most of the crate surface) is not
  measured here.
- The native librocksdb (C++ 8.1.1) bodies are out of scope for this packet.
