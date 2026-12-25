# RE-007 (`#3916`): the check of one account before its liquidation, `0x2c38bc0`, on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: what does the check do that the risk step runs for accounts of class 3 and 4 (`RE-007-node115-i3916-market-liquidation`)?
- Claim status: observations from interpreting the target's bytes; a Rust function compared on every case. Names are inferred.
- Included: `0x2c38bc0..0x2c3907a`. Excluded, and replaced by stand-ins that check their arguments: the perps `0x2a84e60`, the removal of
  orders `0x2bf9910`, the borrow-lend value `0x369d2c0` (interpreted in `RE-010-node115-liquidation-scan`) and the map of counters. No byte
  identity, network or live state. No progress gate is requested and no byte window is registered.

`RE-010-node115-liquidation-step` runs the same function for borrow-lend accounts, always with its flag set. Here it is run alone, also without the flag.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-i3916-account-check/verify.py --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test account_check_115
```

A line of `vectors.txt` is the user, the flag, two answers of the perps, two borrow-lend values and the counters, then `|` and what the target did.

## Observations

1. Both the perps and, only with the flag in `ecx`, the debt are looked at. The flag also goes to `0x2a84e60`.
2. If neither is at risk, the account is healthy. Otherwise its orders are removed (reason 13) and both are looked at again; if neither is
   at risk then, it has recovered.
3. The perps are at risk when `0x2a84e60` returns a list, also an empty one.
4. **A status of the first look at the debt is final.** The debt is not looked at again, and the account stays at risk even if its perps are
   well after the removal. The caller then switches borrow-lend off.
5. The account `0xbb..` is never at risk for its debt, but a status counts for it too.
6. The counters `+0x40` (checks) and `+0x48` (removals) of the exchange and of the account go up by one and saturate.

## Implementation and comparison

`exchange::account_check::account_check` works on the exchange's counters; `CheckHost` has the three callees. A `RiskHost::check` can
call it. `src/exchange/tests/account_check_115.rs`: 1173 of 1173 calls equal, with the order of the callees.

Controls (`offline.log`): 22 of the 24 reached branches are noticed when inverted. `0x2c38d8a` only changes how a debt at risk
is to be planned, and the first look's answer to that is not used; `0x2c38ea2` guards a free. Nine single edits of the Rust function each fail the replay.

## Limits

- `0x2a84e60` itself, which has the margin of the perps over all DEXes, is not joined.
- The last byte of the result, how the debt is to be planned, is in `vectors.txt` but not returned by the Rust function. The risk step does not read it.
