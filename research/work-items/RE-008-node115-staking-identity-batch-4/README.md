# RE-008: node #115 staking identity, batch 4

Two complete staking withdrawal functions rebuilt from independent Rust and
compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `request_withdrawal` | `0x3c3bbd0..0x3c3bf47` | 887 | 6 | 863/863 |
| `free_balance` | `0x3c3bf50..0x3c3c252` | 770 | 5 | 750/750 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- A withdrawal first checks the account's lock date. A date still ahead is
  error `0x141`; a date that has passed is cleared, even if a later check
  then refuses the request.
- The amount plus a second value must not exceed the free balance, or the
  error is `0x142`. Overflow of the sum gives the same error.
- The free balance is liquid plus delegated stake, less pending withdrawals,
  floored at zero. It is absent when the first sum overflows, and the request
  treats that as zero.
- Its third argument is a one-byte flag that skips the pending subtraction.
  Declaring it as `u64` changes two instructions after the call.
- The request then passes the liquid balance alone to the queue insert.

Earlier packets established the behaviour:
[withdrawal queue](../RE-008-node115-staking-withdrawal-queue/README.md) and
[account wrappers](../RE-010-node115-account-wrappers/README.md), which shows
that the second value is the caller's fee total. `src/action-dispatch`
(`accounts.rs`) and `src/node115-staking` (`withdrawal_queue.rs`) already
implement it, so no crate changes.

## Not claimed

- The queue insert `0x36cb770` is an opaque ABI contract. The ring searches
  `0x4556850` and `0x4557ad0` and the delegated total `0x4221a90` get no
  credit here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-4/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_4 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
three pointer slots and reject every single-byte change outside relocations
and every wrong destination. The full mode also rejects fifteen source edits.
