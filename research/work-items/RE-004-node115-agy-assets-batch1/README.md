# RE-004: Node #115 `assets` Batch 1 (5 FDEs, +4396 B)

- **Component**: `assets` (first-party)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope**: 5 complete `.eh_frame` FDEs (4396 B total, 4108/4108 fixed-equal outside 72 bound ELF relocations, 0 non-relocation diffs).

## Matched FDEs

| Window ID | FDE Range | Size (B) | Fixed-equal / Masked |
| --- | --- | ---: | ---: |
| `node115-agy-assets-b1-30177a0` | `0x30177a0..0x30178bb` | 283 | 263/263 (5 ELF relocs) |
| `node115-agy-assets-b1-37bf240` | `0x37bf240..0x37bf538` | 760 | 708/708 (13 ELF relocs) |
| `node115-agy-assets-b1-4d7bc00` | `0x4d7bc00..0x4d7bf91` | 913 | 849/849 (16 ELF relocs) |
| `node115-agy-assets-b1-5b8f0e0` | `0x5b8f0e0..0x5b8f5a4` | 1220 | 1144/1144 (19 ELF relocs) |
| `node115-agy-assets-b1-5b96410` | `0x5b96410..0x5b968d4` | 1220 | 1144/1144 (19 ELF relocs) |

## Reconstructed Semantics

1. **`0x30177a0` (`crates/enum_drop`, 283 B)**: `core::ptr::drop_in_place` for the 8-byte-headed record containing a niche-packed enum (`Niche(String, L1Map<u64, [u64; 4]>)` vs `Other(SubEnum8)` with two `io::Error`, two `String`, and four `u64` arms).
2. **`0x37bf240` (`crates/fresh_px`, 760 B)**: `<Map<Map<Range<usize>, _>, _> as Iterator>::fold` mapping `(start..end)` to `(dex_idx * 10_000 + i, fresh_px)` using `node115_base::time::Sample + 20.0` (saturating at `NaiveDateTime::MAX`).
3. **`0x4d7bc00` (`crates/rmp_record`, 913 B)**: `#[derive(Serialize)]` for the 5-field asset metadata record (`at`, `ndo`, `vnm`, `a`, `sd`) serialized through `rmp_serde::to_vec_named` buffered `RuntimeConfig` inside `L1Map`.
4. **`0x5b8f0e0` & `0x5b96410` (`crates/deployer_filter`, 1,220 B x 2)**: `SpecFromIterNested::from_iter` collecting `BTreeSet<u64>` tokens whose `TokenInfo.deployer` (at `+0x142`, stride `0x158`) equals `None` for admin/zero user or `Some(user)` otherwise, across the two exchange layouts (`admin` at `+0x4a78` and `+0x3f08`).

## Verification

```sh
(cd research/work-items/RE-004-node115-agy-assets-batch1 && sha256sum -c MANIFEST.sha256)
for c in enum_drop deployer_filter fresh_px rmp_record; do
  CARGO_HOME=/tmp/empty-cargo-home cargo +1.95.0 test --release --offline --locked --manifest-path research/work-items/RE-004-node115-agy-assets-batch1/crates/$c/Cargo.toml
done
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-004-node115-agy-assets-batch1/verify.py --rebuild --check
python3 -B -m unittest tests/test_agy_assets_batch1_115.py -v
```
