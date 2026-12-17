# RE-004 · Referral discount, claim rewards, and fee-distribution scaling emulation · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is never executed; `tools/x86_115.py` interprets the pinned ELF bytes offline.

## Claim (behavior evidence, no gate change by itself)

Three core `fees` FDEs are interpreted from entry to return (or overflow panic hook) on 38 boundary
cases and checked against 28 one-byte code mutations:

1. **`FeeTracker::active_referral_discount` (`0x3c17390..0x3c17590`, 512 B)** — 14 cases + 9 controls:
   - absent user, unreferred user, invalid referrer tag, empty map, exact `$25,000,000` shifted cap
     boundary (`2_499_999_999 >> 8 == 0x9502f8` returns `referral_discount` vs
     `2_500_000_000 >> 8 == 0x9502f9` returns `0.0`), multi-token sum, wrapped deque ring,
     tree-form iteration, and `u64::MAX` overflow saturation reporting `l1/src/qtys/impl_ntl.rs:682:1`.
2. **`FeeTracker::claim_rewards` (`0x3c17fc0..0x3c18252`, 658 B)** — 11 cases + 11 controls:
   - runs `0x4506370..0x45065c0` (`L1Map::iter_mut` next) as real target code on deque fixtures;
   - absent user (`0xaa`), empty map (`0xaa`), all-zero unclaimed (`0xaa`), dust one below `$1.00`
     (`0x5f5e100`) threshold (`0xab`), `None` token conversion (`0xab`), exact threshold equality
     (`0x1a2`), mixed zero/dust/`None`/claimable partial claim, wrapped ring, and `claimed_rewards`
     overflow saturation reporting `l1/src/qtys/mod.rs:835:1`.
3. **`FeeDistributionRecord::scale_x100` (`0x46a6860..0x46a69cf`, 367 B)** — 13 cases + 8 controls:
   - optional primary (`tag == 1`) and optional secondary (`cap != 0x8000000000000000` niche),
     exact `u64::MAX / 100 = 184467440737095516` pass boundary, and `+ 1` overflow panic at
     `0x6493610` (`l1/src/fees/compute.rs:45:42`) for each of the 5 checked multiplications
     (`gross`, `rebate`, `primary`, `secondary_total`, `protocol`).

`src/node115-fees/tests/referral_rewards_scale_emulation.rs` replays all 38 rows of `cases.tsv`
directly against `FeeLifecycleTracker::active_referral_discount`, `FeeLifecycleTracker::claim_rewards`,
and `FeeDistributionRecord::scale_x100` with 38/38 agreement.

## Limits

- User table lookups (`0x4716f00`, `0x4717930`), tree-form next (`0x37c6220`), token price lookup
  (slot `0x64e7168`), `$1` minimum threshold conversion (`0x4217e60`), `Vec::grow_one` (slot
  `0x64e64d8`), overflow diagnostic (slot `0x64e4ea8`), and `panic_const_mul_overflow` (slot
  `0x64df830`) are hooks that check their arguments.
- Fixture layouts and function names are inferred. No identity claim; no component gate changes.

## Reproduce

```sh
python3 research/work-items/RE-004-node115-referral-rewards-scale-emulation-115/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test referral_rewards_scale_emulation
```
