# RE-011-i3921-info-api-json-serializers-wave1-115

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` ThinLTO reconstruction of **14 previously uncovered first-party `info-api` (`#3921`) `serde_json` (`raw_value` feature) serializer FDEs** in Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Results

- **14/14** brand-new, zero-overlap first-party `info-api` serializer FDEs (`+4,755 B` total).
- **0 non-relocation mismatches** across all 14 FDEs (`relocation_qualified: true`).
- **124 / 129 relocations placed zero-peeking** from registered `byte_progress.load_registry()` windows, pure ELF `.rela.dyn` `R_X86_64_RELATIVE` GOT entries, and unique 1-hit `.rodata` string anchors -> **`4,735 / 4,755 B` (`99.58%`) raw-equal**!
- **10 / 14 FDEs reach `100.00%` raw-equal** (`3,661 B`):
  - `StakingLinkStatus::serialize` (`0x2ed73c0`, `594 B`, `17/17` relocs)
  - `SingleUserRef::serialize` (`0x2ee2b20`, `214 B`, `4/4` relocs)
  - `SingleMasterRef::serialize` (`0x2ee2c00`, `214 B`, `4/4` relocs)
  - `TotalNetDeposit::serialize` (`0x2f15560`, `214 B`, `4/4` relocs)
  - `NamedOnly::serialize` (`0x2f16640`, `214 B`, `4/4` relocs)
  - `CategoryInfo::serialize` (`0x2f052a0`, `402 B`, `11/11` relocs)
  - `CategoryBrief::serialize` (`0x2f05440`, `360 B`, `9/9` relocs)
  - `Leverage::serialize` (`0x2f061b0`, `573 B`, `18/18` relocs)
  - `BoleReserveInfo::serialize` (`0x2f0fa60`, `519 B`, `20/20` relocs)
  - `VaultsSummary::serialize` (`0x2f13010`, `357 B`, `9/9` relocs)
- **4 / 14 FDEs** honestly leave 5 unregistered `SerializeMap::serialize_entry` callees masked:
  - `ChildAddressesRef::serialize` (`0x2ed8660`, `214 B`, `3/4` relocs)
  - `DexToStateOnly::serialize` (`0x2f180e0`, `214 B`, `3/4` relocs)
  - `PerpMeta::serialize` (`0x2f18910`, `333 B`, `7/9` relocs)
  - `PerpDexDeployer::serialize` (`0x2f16170`, `333 B`, `11/12` relocs)

## Reproduction

```bash
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-i3921-info-api-json-serializers-wave1-115/Cargo.toml
python3 -O research/work-items/RE-011-i3921-info-api-json-serializers-wave1-115/verify.py --build --double-build
python3 -O -m unittest tests/test_info_api_i3921_json_serializers_wave1_115.py
```
