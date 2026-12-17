# RE-010 #3919 · Ordinary perpetual batch to builder credits

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Exchange base `099b149387ad968e4369a68cbf2d2a20d762f2fd`, unchanged through
`7fb40fabb5a140df814ecb1814539bec256bd072`. Following the
[replacement work](../../RE-006-node115-priority-level-and-books/modify-builder-fix/)
at `0be6aee275153d334aa24fc06836cae2e57f8d80`, this connects the ordinary
batch's settled fill to the two fee ledger maps before the next row.
The [earlier split probe](../fill-distribution-3919/) began with an
already computed pool and supplied a key.

## Observations and interpretation

[Selected bytes](static.log) use ELF VAs and local RSP offsets in hex.
FDEs bound decoding. Follow a returning class-zero placement.

* Prepared +28 goes via 2703302, stack 38 and f8 to argument +28 at
  270354a. The separate optional builder starts at 130 (argument +60).
  2c6a6b5 saves the asset through RBX and stack 20 to f0. Its pointer
  goes to 1b8, offset a8 from 110 passed on the stack at 2c6a905.
  Six pushes, return address and frame 198 explain 2c3a17d's +1d0.
  2c3cbad saves that pointer. After 23ea310 returns, 2c3cd35 reloads
  its value and divides by 10,000 for the [event drain](../../RE-004-node115-fill-side-events-115/).
* 2419927 bounds this index by exchange +7d0. R13 is +7c8's array
  plus index × 510. Tag 8 with nonzero price and valid cloned sides
  passes R13 and exchange +7d8 to 44896f0. The **quote token** inference
  comes from the independent [priority conversion](../../RE-010-node115-exchange-priority/)
  at 2c2ecb7 using the same array, stride and +58 for 3c49220.
  4489b3e loads this key for extra credit. The present-share path
  saves it at 108 while R12 counts bytes and restores it at 4489cb2
  for 3c1ae50. The amount comes from side +70, scaled at 46a6860.
* A zero explicit fee can still pay. At 3c160c5 RSI points to the
  builder copied from +20/+30 of the descriptor, RDX to the user
  from quote +28. Assume mode zero, ordinary addresses, a tag-one
  builder settings hit with +28 equal to 1.0, one threshold/value
  pair (1.0, 0.25) and a user settings miss. Equality passes 3c15583.
  The miss at 3c155f8 keeps multiplier 1 and 3c157ac skips the user's
  tier. 3c157e6 returns (0.25 − 0) × 1 with success. Thus bid base
  trunc(10,000,000 / 2048) contributes 1,220 at 3c162a0. The ask's
  direct 13 units truncate to 1,299 before scaling and splitting.

## Replay and limits

From repository root with cached dependencies and make fde-index output.

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry
d=$p/batch-credit-3919
python3 -B "$p/fill-distribution-3919/trace.py" | cmp - "$p/fill-distribution-3919/static.log"
python3 -B "$d/trace.py" | cmp - "$d/static.log"
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=$PWD/work/pay3919/target
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --test trading execute_perp_batch -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml -- --test-threads=1
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Offline excerpts](offline.log) retain failures and suite summaries.
Run the focused command with just the trading test on base, then with
the patch. For separate controls in credit_perp_fill replace the key
with fill.asset.0 or insert an arm returning None for
`(Some(_), Some(builder)) if builder.fee == 0` before the present arm.
All three fail after both quoted amounts agree. The corrected suite
passes 225 tests. Synthetic quote token 1 distinguishes asset and PDI
zero. Rest and the rejected second IOC add no builder credits.
The shared volume helper keeps the referral snapshot synchronized.

Only the ordinary execute_perp_batch caller drains these fee records.
No block admission, modify execution, persistence, complete volume
windows, overflow rollback, named DEX fixture, captured execution,
binary comparison, masks or gate claim. Lookup outcomes are inputs.
Next check the block handler's builder admission and persisted ledger.
