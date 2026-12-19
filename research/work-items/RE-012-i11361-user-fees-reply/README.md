# RE-012 #11361 · The userFees reply of #115: arm 21, its payload and where the reader fills it

- Component ID: info-api / hl-node HTTP server (request 20 `userFees`, reply arm 21)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `d651bf0d8e` (origin/main)
- Claim status: observation (the interpreted replies, the payload layout, the anchors of the
  reader); inference (field meanings from the key names; the reader's sources, which were read
  and not interpreted)
- Scope included: the selector `0x2f00c30` arm 21, constructor `0x2ef9110`, writer `0x2ed6f70`
  and everything they reach; the stores of the reader `0x297b000`. Excluded: the bodies of the
  daily row closure `0x2c81080`, the rate call `0x3c18260`, the schedule conversion `0x2ed6590`,
  the referral call `0x3c17390`, and serving the request from hl-node state.

The ELF was read as data; nothing was executed.

## Question

`hl-node` answers `userFees` with 500, and info-api's `UserFeesSnapshot` writer was never compared
with #115 (`RE-015-i3921-info-reply-bytes-115` covers 25 other arms). What bytes does #115 write
for this reply, from which payload, and where does the reader take each field from?

## Evidence

[`verify.py`](verify.py) runs the selector `0x2f00c30` with [`tools/x86_115.py`](../../../tools/x86_115.py)
on five payloads built in memory, using the machine, allocator and helpers of
`RE-015-i3921-info-reply-bytes-115/verify.py`. Everything the arm reaches runs from #115 bytes,
including serde_json, the f64 text helper and chrono's `NaiveDate` Display `0x1628bc0` (slot
`0x64e1158`). Each run must free every payload block with its exact size through the arm's drop
`0x2f02a40`, which fixes the four vector positions and strides. [`replies.tsv`](replies.tsv) holds
the five replies; [`observations.txt`](observations.txt) is the output of `verify.py --check`.

1. **userFees is the dataful variant of the reply enum.** The selector keeps index 0x15 when the
   first word minus 2 borrows (`cmovae` at `0x2f00c4b`); arm 21 (`0x2f011a9`) copies 0x120 bytes
   from the reply start (`0x2f011ac`) and calls `0x2ef9110`, which calls `0x2ed6f70`. The first
   word is the trial tag (0 or 1).
2. **Payload (0x120 bytes).**

   | offset | field | writer |
   |---|---|---|
   | +0x00 | trial tag u64 (0 None, 1 Some) | `0x2ec6f70` |
   | +0x08 | trial: 4 f64 `perpCrossBaseRate`, `perpAddBaseRate`, `spotCrossBaseRate`, `spotAddBaseRate`; u64 `endTimestamp` | `0x2ed6df0` |
   | +0x30 | `nextTrialAvailableTimestamp`: tag u64 (1 Some), u64 | `0x2ec8740` |
   | +0x40 | `dailyUserVlm` Vec, 0x20-byte rows: f64 `userCross`, `userAdd`, `exchange`; `NaiveDate` `date` at +0x18 | `0x2ec3ee0` → `0x2ed7620` |
   | +0x58 | `feeSchedule.tiers.vip` Vec, 0x28-byte rows: `ntlCutoff`, `cross`, `add`, `spotCross`, `spotAdd` | `0x2ec0be0` → `0x2ed6b50` |
   | +0x70 | `feeSchedule.tiers.mm` Vec, 0x10-byte rows: `makerFractionCutoff`, `add` | `0x2ebb9c0` → `0x2ed6a30` |
   | +0x88 | `feeSchedule.stakingDiscountTiers` Vec, 0x10-byte rows: `bpsOfMaxSupply`, `discount` | `0x2ec0950` → `0x2ed6910` |
   | +0xa0 | `feeSchedule` f64 `cross`, `add`, `spotCross`, `spotAdd`, `referralDiscount` | `0x2ed7210` |
   | +0xc8 | f64 `userCrossRate`, `userAddRate`, `userSpotCrossRate`, `userSpotAddRate`, `activeReferralDiscount`, `feeTrialEscrow` | `0x2ebfd30` |
   | +0xf8 | `activeStakingDiscount`: f64 `bpsOfMaxSupply`, `discount` (not optional) | `0x2ec2c40` → `0x2ed6910` |
   | +0x108 | `stakingLink` tag byte (3 None; 0 `requested`, 1 `tradingUser`, 2 `stakingUser`), address +0x109 | `0x2ebd5f0` → `0x2ed73c0` |

3. **Order and presence.** The keys come in the order `dailyUserVlm`, `feeSchedule` (`cross`,
   `add`, `spotCross`, `spotAdd`, `tiers` {`vip`, `mm`}, `referralDiscount`,
   `stakingDiscountTiers`), the four user rates, `activeReferralDiscount`, `trial`,
   `feeTrialEscrow`, `nextTrialAvailableTimestamp`, `stakingLink`, `activeStakingDiscount`.
   `0x2ed6f70` has no skip test: `trial`, `nextTrialAvailableTimestamp` and `stakingLink` are
   written as `null` when empty (`movl $0x6c6c756e` at `0x2ec704c` for the trial). Every f64 is a
   quoted decimal; `endTimestamp` and `nextTrialAvailableTimestamp` are bare integers. The tags of
   `stakingLink` write `"type"` then `stakingUser` (tags 0, 1) or `tradingUser` (tag 2).
4. **Dates.** `0x1628bc0` writes `YYYY-MM-DD` for years 0 to 9999 and a sign with at least four
   digits otherwise (`+10000-01-01`, `-0001-12-31`); leap days of 1972, 2000 and the years 0, 9999
   and 10000 are in the vectors.
5. **The reader `0x297b000`** (called by the timed closure `0x2a41e60`; read, not interpreted;
   anchors with bytes in `observations.txt`):
   - `dailyUserVlm`: `0x237c590` collects `(0..=14).rev()`, 15 rows, oldest first; the row closure
     `0x2c81080` takes the date `today - i` through the add-days slot `0x64e0aa0` and reads the
     volume maps of the user and its sub-accounts (`0x4716880` at exchange +0x47c8) and of each
     DEX (+0x1338, 0x510-byte rows).
   - the four user rates, the trial and `activeStakingDiscount.bpsOfMaxSupply` come from the call
     through slot `0x64e6a50` (`0x3c18260`) on the fee state at exchange +0x1348; a zero
     `NaiveDate` there means no trial, else its day in milliseconds is `endTimestamp`.
   - `feeSchedule`: slot `0x64e6da0` → `0x2ed6590` (see `RE-012-info-staking-discount-tiers-115`).
   - `activeReferralDiscount`: slot `0x64e6da8` → `0x3c17390`.
   - `feeTrialEscrow` and `nextTrialAvailableTimestamp`: the record that `0x2b6e2b0` finds at
     exchange +0x13f8 (the reader of `maxBuilderFee`): a balance at record +0xa0 divided by ten to
     the token's decimals, and the date at record +0xc0 plus 90 days, in milliseconds.
   - `stakingLink`: the map at exchange +0x4c10; no row gives tag 3.
   - `activeStakingDiscount.discount`: the last row of the stake tiers at exchange +0x1380 whose
     first value is at most `bpsOfMaxSupply`, else 0.
6. **Controls.** Six mutations (link None tag, `referralDiscount` slot, vip stride, date slot, a key
   letter, the trial test) each change 1 to 5 of the 5 replies.

## Result

`src/hl-node/src/user_fees.rs` holds the payload as `UserFees` and writes it; its test rebuilds
each of the five payloads from `replies.tsv` and gets the #115 body byte for byte.

info-api's `UserFeesSnapshot::to_json` (`src/info-api/src/response/extended.rs`) differs from
#115 in five ways: it has no `tiers` and no `stakingDiscountTiers`; it leaves `trial` and
`stakingLink` out when empty instead of writing `null`; `trial` is a string instead of the
five-field object; `activeStakingDiscount` is an optional string instead of the always-present
`{bpsOfMaxSupply, discount}`. That crate belongs to the #3921 lane and is not changed here.

## Reproduce

Linux x86-64, Python 3.12.3, from the repository root:

```sh
p=research/work-items/RE-012-i11361-user-fees-reply
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --check | diff -u "$p/observations.txt" -
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml --lib user_fees
```

## Limits and next step

- hl-node still answers `userFees` with 500. Serving it needs the rows of `0x2c81080` (which
  volume per day, with sub-accounts and DEXes), the rates of `0x3c18260` and the schedule
  conversion `0x2ed6590` interpreted, then mapped onto `fee_tiers.rs`; hl-node has no trials,
  referrals, staking links or trial escrow, which #115 reads here.
- The payload values are constructed; a passing reply shows the layout and the text, not state.
- No progress gate is requested.
