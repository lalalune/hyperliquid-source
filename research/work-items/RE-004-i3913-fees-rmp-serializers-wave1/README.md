# RE-004-i3913-fees-rmp-serializers-wave1

Clean-room Rust (`#![forbid(unsafe_code)]`, zero external Cargo dependencies) reconstruction of **12** strictly disjoint, previously uncompared first-party Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) `fees` (`#3913`) `rmp_serde` `SerializeStruct` serializers (**`+5,971 B`**) at **0 non-relocation byte diffs** across **8** compiled shapes.

## Covered FDEs (12 windows, 5,971 B)

| Family | Symbol | Target VAs | Size | Non-reloc diffs |
| --- | --- | --- | ---: | ---: |
| `StakingDiscountTiers` | `ser_stake_discount_tiers_272` | `0x282f6f0`, `0x37bcaa0`, `0x5679010` | `3 × 272 B = 816 B` | `0` |
| `MmTier` (CGU2) | `ser_mm_tier_312` | `0x36a3760` | `312 B` | `0` |
| `StakingDiscountTier` (CGU1) | `ser_staking_discount_tier_255` | `0x2766080` | `255 B` | `0` |
| `StakingDiscountTier` (CGU2) | `ser_staking_discount_tier_302` | `0x36a5100` | `302 B` | `0` |
| `VipTier` (CGU2) | `ser_vip_tier_458` | `0x36a3bf0` | `458 B` | `0` |
| `FeeSchedule` (CGU1) | `ser_fee_schedule_900` | `0x2765730` | `900 B` | `0` |
| `FeeSchedule` (CGU2) | `ser_fee_schedule_897` | `0x36a44d0` | `897 B` | `0` |
| `UserFeeBucket` (`V/U/C/r/F/T`) | `ser_user_fee_bucket_677` | `0x28b8ca0`, `0x3c1e3a0`, `0x549b060` | `3 × 677 B = 2,031 B` | `0` |

## Reproduction & Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-004-i3913-fees-rmp-serializers-wave1/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_fees_i3913_rmp_serializers_wave1_115.py
```
