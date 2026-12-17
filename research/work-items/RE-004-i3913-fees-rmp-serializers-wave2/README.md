# RE-004-i3913-fees-rmp-serializers-wave2

Clean-room Rust reconstruction (`#![forbid(unsafe_code)]`, zero external Cargo dependencies, `rustc 1.95.0`) of **8 strictly disjoint first-party `fees` (`#3913`) `rmp_serde` `L1Map` field serializer FDEs (`2,306 B`)** in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) at **0 non-relocation byte diffs**.

## Covered FDEs (8 windows, 3 compiled shapes, 2,306 B)

- `FeeTracker::daily_exchange_scaled_and_raw_vlms` (`Vec` writer `named@0xb`, `3 x 289 B = 867 B`): `0x282e080`, `0x44f5e80`, `0x5b6ad90`
- `FeeTracker::daily_exchange_scaled_and_raw_vlms` (`BufWriter` `named@0x1b`, `3 x 289 B = 867 B`): `0x282ec90`, `0x44f8850`, `0x5b68f20`
- `FeeTracker::collected_builder_fees` (`Vec` writer `named@0xb`, `2 x 286 B = 572 B`): `0x3d35c40`, `0x56744b0`

## Verification

```bash
python3 -O -B research/work-items/RE-004-i3913-fees-rmp-serializers-wave2/verify.py --verify --rebuild
python3 -O -B -m unittest tests/test_fees_i3913_rmp_serializers_wave2_115.py
```
