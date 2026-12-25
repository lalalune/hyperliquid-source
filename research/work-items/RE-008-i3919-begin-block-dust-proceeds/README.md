# RE-008 #3919: 0x3bfaec0 pays the proceeds of begin_block's dust conversion

- Component: exchange (issue #3919, `begin_block`). It follows
  [`RE-008-node115-begin-block-spot-dust-gather`](../RE-008-node115-begin-block-spot-dust-gather/README.md)
  (the dust goes to the system address) and
  [`RE-008-node115-begin-block-spot-dust-order`](../RE-008-node115-begin-block-spot-dust-order/README.md) (it is sold).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No reference source.
- Status: each row is an observation from a run of the target's instructions from the entry of `0x3bfaec0`.
  The names "proceeds" and "records" are inferences. The binary is read as data and never executed.
- Included: the FDE `0x3bfaec0..0x3bfb644` (slot `0x64e78f0`, relocated to `0x3bfaec0`) with, as target code, the
  collection of the amounts `0x3d72aa0`, the split `0x3bfd3c0` with its sort and `0x3d5e540`, the hold
  `0x3bf4b00`, the user and token entries, the record insert `0x3c003c0` and the set insert `0x3708fc0`.
- Not included: the clock reads `0x5c842e0` and `0x5c84210` (stand-ins; their result is only written to the frame),
  the formatter behind `0x64df6e8` (one row has an error without its text), the body of the alert `0x4524e40`, the
  start of the logger at `0x3bfb5be`, and the panic at `0x3bfb5af` (not reachable after a hold was granted).

## The call

begin_block `0x54a9c70` calls it at `0x54adba8` with (out, exchange `+0x80`, _, the group's users with their
amounts, `r12`). `r12` is the total of token 0 of the system address `0xee` x 20, or 0 if it has none. On an error
(`0x54adbb8`) begin_block goes on with an empty set and calls `0x5630000`. Then it emits an event through slot
`0x64ebc38`, and the sweep `0x3bfc100` takes what is left of token 0 (`0x54addc9`).

## Observations

1. `0x3bfd3c0` splits the total in proportion to the amounts: `floor(amount / sum * total)` in binary64. The
   smallest share is 0 (`0x3bfaff7`) and the claw-back fraction is 1.0 (`0x4592b0`). What the rounding leaves goes
   to the largest amount (`equal-amounts`: 334, 333, 333). If it gave too much, the largest amount loses it
   (`above-by-1`). Equal amounts keep the order of the addresses.
2. No amounts, amounts that are all 0, or a sum above 2^64 - 1 give the error `0x109`, "total balance of token is
   zero", and no change.
3. In the order of the split, `0x3bf4b00` puts each share on hold at the system address. If it refuses, the loop
   ends (`0x3bfb16c`). The function still returns `0x1a2`, and the users before stay paid (`short-second`,
   `held-second`).
4. The share leaves total and hold of the system address. `(user, 0)` goes into the map at spot `+0x590`. The
   user's total gains the share. It saturates with one alert, argument `0x6487460` (`credit-saturates`). Hold and
   `entry_ntl` of the user stay.
5. The result is a `BTreeSet` of the users reached, also those with a share of 0 (`small-share-0`, `total-0`).
6. The system address may be in the group. It gets its share back (`system-in-group`).

## Rust

`src/exchange/src/spot_dust_proceeds.rs` (`pay_dust_proceeds`) uses the existing model of the split,
`clearinghouse::spot_clearinghouse::reconcile_pro_rata_distribution`. The test
`src/exchange/tests/begin_block_spot_dust_proceeds_115.rs` computes every row of the vectors: calls, status, error text,
returned set, alerts, balances and records.

44 runs: 39 return a set (8 of them stop early), 5 return an error. Vectors sha256
`79da6cbe034e3f89fa89ce2c2f8880073dd317ef27b77a8bf1132dd0b279d6fb`.

`verify.py --self-test` changes the target at `0x3bfaff7`, `0x3bfb16a`, `0x3bfb273`, `0x3bfb372`, `0x3bfb380` and
`0x3bfd64c`. Each change alters its row. `offline.log` has the output, the Rust test and faults in the Rust source,
one at a time. Each fails the test.

## Limits

- The record map starts as a ring with one-level sets.
- Groups of up to nine users. The map of the amounts was run as a ring, as one leaf, and as a root with two leaves.
- `hl-node` does not run the dust conversion. No gate changes.

## Reproduce

```sh
P=research/work-items/RE-008-i3919-begin-block-dust-proceeds
python3 -B $P/verify.py --check --self-test
cargo +1.95.0 test --offline --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_proceeds_115
(cd $P && sha256sum -c MANIFEST.sha256)
```

## Next question

The event between the split and the sweep: `0x54adc72..0x54addba`, with the iterators `0x5b95910` and `0x4dbf230`
over the amounts and the returned set, and the event constructor `0x51fbf70`.
