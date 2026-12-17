# RE-001 node #115: `L1Map::insert` (direct-match form) and `alloc` specializations — Wave 4

Issue #3906. Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Static analysis
and compilation only; neither the probe nor the captured node binary is executed.

## Summary

Compiling a zero-registry Rust 1.95.0 ThinLTO probe (`overflow-checks = true`,
`tikv-jemallocator = "=0.6.0"` patched from vendored workspace paths, `0` `crates.io`
entries in `Cargo.lock`) reproduces **18 previously unregistered complete `.eh_frame`
FDEs (15,545 bytes)** with zero byte differences outside relocation fields, exact
`.gcc_except_table` LSDA equality, verified `.rodata`/panic-`Location` constants, and
consistent 1-to-1 relocation target resolution:

| Family | Ownership | Windows | Bytes | Key / Value stand-ins |
| --- | --- | ---: | ---: | --- |
| `insert_direct` | first-party `foundation` | 8 | 10,449 | `Key16U8 => Option<Words<4>>` (`3×1,286 B`: `0x2dc6100`, `0x3cdf1a0`, `0x4dd8450`), `Key16U8 => NonZeroU64` (`2×1,118 B`: `0x2dbdb20`, `0x4dd9bd0`), `i32 => (Words<3>, bool)` (`2×1,199 B`: `0x2dc53e0`, `0x4dd2240`), `String => Bytes<20>` (`1,957 B`: `0x4dd59a0`) |
| `from_iter` | `rust-alloc` | 5 | 3,491 | `0x234da80`, `0x5b7ea20` (`2×689 B`), `0x234fb30`, `0x235fc00` (`2×680 B`), `0x3dac1e0` (`753 B`) |
| `binary_search_by` | `rust-alloc` | 5 | 1,605 | `0x24c9d70`, `0x24ccbe0`, `0x57f6400`, `0x57f8750` (`4×320 B`), `0x57f6ed0` (`325 B`) |
| **Total** | | **18** | **15,545** | **186 relocation fields verified; 0 overlaps** |

## Findings

1. **Direct-match `L1Map::insert`:** Unlike the closure-wrapped `insert` form in
   `RE-001-node115-alt-l1map-insert`, these 8 first-party `base/src/l1_map/entry.rs:64:17`
   FDEs compile directly from `match self.entry(key) { Entry::Vacant(e) => { e.insert(v); None }, Entry::Occupied(e) => Some(mem::replace(e.into_mut(), v)) }`.
2. **Signed integer & 16-byte enum keys:** `0x2dc53e0` and `0x4dd2240` (`1,199 B`) use
   signed `i32` comparisons (`setl`/`setg`); `0x2dc6100`/`0x3cdf1a0`/`0x4dd8450` (`1,286 B`)
   and `0x2dbdb20`/`0x4dd9bd0` (`1,118 B`) use a 2-variant 16-byte ordered enum key
   `enum Key16U8 { A(u8), B(u8, u64) }`.
3. **Unknowns preserved:** Stand-in types establish exact layout, alignment, niche, and
   ordering semantics, not original domain identifiers. Library windows (`rust-alloc`) are
   labeled as dependency windows and carry no first-party credit.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-insert-wave4/rebuild.py --self-test
python3 -B -m unittest tests.test_foundation_l1map_insert_wave4_115
```

[offline.log](offline.log) records two clean empty-`CARGO_HOME` offline Rust 1.95.0
rebuilds with identical probe object SHA-256 digests and `--self-test` verification.
