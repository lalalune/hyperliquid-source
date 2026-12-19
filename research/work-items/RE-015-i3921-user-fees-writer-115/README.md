# RE-015 #3921: the info-api userFees writer against the five #115 replies of arm 21

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `9e07050f5e`. No reference source for the node code.
- Claim status: observation, inherited from `RE-012-i11361-user-fees-reply` (the five reply
  bodies of the #115 selector `0x2f00c30` arm 21, `0x2ef9110` -> `0x2ed6f70`, interpreted from the
  pinned ELF); observation for the info-api comparison made here.
- Scope included: the info-api `UserFeesSnapshot` writer (`src/info-api/src/response/extended.rs`)
  and its types; the `userFees` arm of `InfoApiServer`, which serves the snapshot unchanged.
- Scope excluded: the reader `0x297b000` (where each field comes from in node state), the
  `userFees` answer for a user without a snapshot entry (info-api writes its default), byte
  identity, and every progress gate. No byte window is registered.

## Why

`RE-012-i11361-user-fees-reply` (lane i11361, merged in #12665) interpreted the #115 `userFees`
reply and listed five ways the info-api writer differed from it: no `tiers` and no
`stakingDiscountTiers` in `feeSchedule`; `trial` and `stakingLink` left out when empty instead of
`null`; `trial` written as a string instead of the five-field object; `activeStakingDiscount` an
optional string instead of the always-present `{bpsOfMaxSupply, discount}`. That packet fixed the
hl-node writer only and left the info-api crate to this lane.

## Change

`UserFeesSnapshot` now has the #115 payload's shape: `FeeScheduleSnapshot` gains `vip`
(`VipFeeTier`: `ntlCutoff`, `cross`, `add`, `spotCross`, `spotAdd`), `mm` (`MmFeeTier`:
`makerFractionCutoff`, `add`) and `staking_discount_tiers` (`StakingDiscountTier`); `trial` is
`Option<FeeTrialSnapshot>` (four quoted rates and a bare `endTimestamp`); `active_staking_discount`
is a `StakingDiscountTier`. `to_json` writes every key in the node's order, with `null` for an
empty `trial`, `nextTrialAvailableTimestamp` and `stakingLink`. Values stay pre-formatted strings,
as elsewhere in the crate.

## Evidence

`src/info-api/tests/user_fees_115.rs` includes `RE-012-i11361-user-fees-reply/replies.tsv`,
rebuilds each of its five payloads as a `UserFeesSnapshot` (f64 bits through `wire_amount`, the
crate's text of the #115 f64 helper; day numbers through chrono's proleptic `NaiveDate` text,
including `-0001-12-31` and `+10000-01-01`), and requires:

- the writer's output to equal each #115 body byte for byte (5/5);
- `InfoApiServer` to answer `{"type":"userFees","user":..}` with status 200 and that body (5/5);
- the empty snapshot to write `"trial":null`, `"nextTrialAvailableTimestamp":null`,
  `"stakingLink":null`, empty `vip`/`mm`/`stakingDiscountTiers` and the object
  `activeStakingDiscount`.

The five replies cover: empty and 14-row `dailyUserVlm`; empty and 6-row `vip`, 3-row `mm`, 1- and
7-row `stakingDiscountTiers`; a trial and no trial; `nextTrialAvailableTimestamp` null, 0,
1712592000000 and `u64::MAX`; all three link kinds and none; extreme decimals
(`0.0000000001`, `1180591620717411303424.0`).

Before this change the writer matched 0 of the 5 bodies. `extended_variants_and_router` asserted
the old string `trial` and string `activeStakingDiscount`; its fixture and assertions now use the
object forms.

Mutation controls: `controls.sh` applies five source faults to the writer (empty trial written
as `{}`, empty link written as `{}`, `mm` key before `vip`, `referralDiscount` from the wrong
field, a quoted `endTimestamp`); each fails the test. The controls of the #115 replay itself
(six mutations) are re-run by `RE-012-i11361-user-fees-reply/verify.py --check`, which
`verify.py` calls.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-user-fees-writer-115
python3 "$p/verify.py"      # re-runs the #115 replay of RE-012-i11361-user-fees-reply, then the test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Unknown and limits

- Which node state fills each field (reader `0x297b000`) is not modelled in info-api; the
  snapshot is supplied by its owner.
- The answer for a user absent from `user_fees` is info-api's default, not a #115 observation.
- No gate change requested.
