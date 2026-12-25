# RE-012-node115-alloc-p03-asset-name-rows: dex-registry asset-name rows collect 0x2eeb760

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Status: **1 window / 1,773 B matches #115 outside its relocation fields** (1,664 bytes raw-equal; 28 relocation
fields: 8 direct calls, 12 GOT calls, 8 data references). Newly registered; the extent was not in any registry
or shard before this packet (overlaps.py: 0 overlaps). No gate is flipped.

## What was compiled

rows.rs (MIT, written here) with build.sh, the recipe of RE-012-info-borrow-lend-rows-115: Rust 1.95.0, the
locked jemalloc harness of RE-010-i3924-json-struct-variant-fields, an rlib at 16 codegen units, then a ThinLTO
staticlib (5 units, top.rs of RE-012-info-margin-rows-115). The hybrid L1Map and its iterator are copied from
RE-012-info-borrow-lend-rows-115/rows.rs; Market and Row from RE-012-info-capped-markets-115/rows.rs. The
function compiled is

    m.iter().map(|(&a, &v)| (asset_name(row, a), v as f64 / 1_000_000.0)).collect::<L1Map<String, f64>>()

where asset_name clones markets[a % 10000].name when a / 10000 == row.dex and returns String::new() otherwise.
Its out-of-line Vec<(String, f64)> SpecFromIter is the window.

## Observations (verify.py; raw output in offline.log)

- The post-ThinLTO SpecFromIter body (1,773 B) equals the complete node FDE 0x2eeb760..0x2eebe4d outside its
  relocation fields. Two clean builds give identical objects.
- Every relocation reaches a consistent node referent: btree map Iter::next 0x2f07d70,
  RawVecInner::reserve::do_reserve_and_handle 0x2ef3770, drop_in_place<Vec<(String, f64)>> 0x2ee7260,
  _Unwind_Resume 0x63f0a50; GOT slots for _rjem_malloc 0x64df480, memcpy 0x64df508, handle_error 0x64df498,
  _rjem_sdallocx 0x64df4a0, unwrap_failed 0x64df830 (one slot per symbol, distinct symbols distinct slots).
- The object's constants equal the node's: the u64-to-f64 conversion pool at 0x451210 and 0x450170 and the
  divisor 1e6 at 0x4599a0. The two unwrap Locations 0x6461658 / 0x6461708 have the same line and column (161:36,
  534:47) and the same path from library/ on (alloc/src/collections/btree/navigate.rs); only the toolchain prefix
  differs (/rustc/<hash>/ in the node, the local rust-src path in this build).
- Negative control: with divisor 1_000_001.0 (build.sh "changed") the body bytes are unchanged but verify.py
  rejects the build on the constant at 0x4599a0.
- The three direct callees also compile here to bodies equal to the node outside relocations (same_size.py lines in
  offline.log); they were already registered and are not credited here.
- Only caller: 0x2f14e2e in the unregistered FDE 0x2f14cd0..0x2f151ac, which is reached only through GOT slot
  0x64e6c68 from the registered dex-registry per-perp fold 0x294b8d0 (RE-007-node115-dex-registry-perp-fold,
  Location l1/src/dex_registry/perp_dex.rs). The caller passes the iterator over its L1Map<u64, u64> at +0x30 and
  its third argument as the Row; it then calls 0x2eeda60 (L1Map from_rows for 32-byte String-keyed rows).

## Inferences

- Component dex-registry: the only caller is the per-perp record constructor (ext::mk of the RE-007 fold). The
  closure is first-party (asset-id arithmetic with 10000 per dex, micro-unit scaling), so the window is
  first-party dex-registry credit with no dependency tag.
- The Row layout (market Vec at +0, dex at +0x50) is the per-dex market table that RE-012-info-capped-markets-115
  reads the same way; the map is plausibly a per-asset limit in micro-units, but the field names are not recovered.

## Unknowns

The real names of the map field and of Row, what 0x2f14cd0 builds around this map, and the value semantics.

## Reproduce

    bash research/work-items/RE-012-node115-alloc-p03-asset-name-rows/build.sh BUILD
    python3 research/work-items/RE-012-node115-alloc-p03-asset-name-rows/verify.py --objects BUILD/rows
    python3 research/work-items/RE-012-node115-alloc-p03-asset-name-rows/verify.py --objects BUILD/changed    (expected FAIL, negative control)
    python3 research/work-items/RE-012-node115-alloc-p03-asset-name-rows/verify.py --check                    (no build; committed body vs node)
    python3 tools/run_tests.py --only tests/test_i11390_p03_asset_name_rows_115.py

## Registry (lead review, 2026-12-24)

The shard research/byte-windows/rust-alloc-p03-asset-name-rows.json was written but not listed in
research/byte-windows.json when it landed (57e872cce4); main lists it as of 3ec973d625. The window also carries
dependency rust-alloc (the body is the alloc Vec SpecFromIter instantiated for the row type; the closure it
inlines is first-party), matching how other component-owned alloc collectors are tagged.
