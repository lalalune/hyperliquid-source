# RE-010 exchange spot quote stake selection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which quote tokens reach arm 1 of 0x2c58c70 for one user?
`src/exchange/src/stake_requirement.rs` now accepts pair records from
`Exchange.spot_meta.universe`, token fields by ID and staking snapshots.
`src/exchange/tests/spot_stake.rs` exercises the public selector and
snapshot builder. The dependency on node115-staking is direct in the
exchange manifest and the exchange and hl-node locks.

## Static observations

1. 0x2c58e60 calls 0x451eae0. Through 0x3dc5dd0 it reaches 0x37c18f0.
   The iterator reads the second qword in each 0x20-byte pair at owner
   +0x90. 0x37c1950 skips ID 0. For chain byte 2, the unsigned comparison
   at 0x37c1955 also skips IDs through 0x56e inclusive. Both precede the
   bounds check at 0x37c1964. Token records have stride 0x158 in the
   vector at +0xa8. For length 5 at +0x40 the code compares four bytes
   and one byte at the pointer in +0x38 with 0x7bc384, excluding exactly
   `USDT0`.
2. The first set goes through 0x39003e0 and 0x358e100. The second pass
   at 0x22c08f0 calls 0x36c8430 via 0x64e4e38 with owner +0x3f08 and
   the user. A match at the active epoch or an all-zero user accepts
   only a zero byte at token +0x142. Otherwise the byte must be nonzero
   and +0x143 must match all 20 user bytes. This holds both before and
   after the first accepted key. 0x243c6d0 and 0x1d13340 form the second
   set. RBP at 0x2c58f83 gives each selected ID in ascending order.
3. The byte map at +0x378 short-circuits only on a present zero value
   at 0x2c59077. Missing or true reaches the date map at +0x358. Missing
   dates contribute one. For a present date the calendar helpers add
   15,811,200 seconds. Equality still counts at 0x2c59282..0x2c5929b.

## Interpretation and limits

The names quote, deployer, disabled and active signer are interpretations
of these fields. The projection combines both sets into one ordered map
and hoists the immutable signer check. A missing token after exclusions
returns `MetaError::SpotTokenOutOfBounds`. The target reaches the diagnostic
with Location 0x64768d8. No recovery or unwinding equivalence is asserted.

The replay interprets 17 target FDEs, including set construction, iteration,
epoch and signer lookup, map access and calendar helpers. It exercises
0–4 pairs, compact and single-leaf tree maps for flags, times and epochs,
and empty or singleton compact validator lists. Allocation, deallocation
and the bounds diagnostic use contracts. Every successful return checks
allocation balance. Vector growth, deeper trees, allocation failure and
unwinding remain outside this comparison. No new matched windows or
milestone changes are claimed.

## Evidence

- Change types: non-ui
- Test results: [records.json](records.json) pins 1,105 inputs, both layouts,
  selected IDs and final units or bounds failure. All 2,210 comparisons
  agreed, including 28 bounds failures. All 12 one-byte changes to the
  interpreted stream changed a result. [validation.txt](validation.txt)
  contains the offline replay and build log excerpts.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-stake/verify.py`
from the repository root with Rust 1.95.0 and the locked crates cached.
The three raw streams go to `work/exchange115/spot-stake-*.txt`. Use
`sha256sum -c MANIFEST.sha256` from this directory to verify the packet.
