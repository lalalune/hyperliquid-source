# RE-008: node #115 staking identity, batch 11

The function that adds delegated wei to a (user, validator) pair, rebuilt from
independent Rust and compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `delegate` | `0x4221f40..0x4222753` | 2067 | 31 | 1943/1943 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

1. A balance below the amount gives `0x10b`. This is the only refusal.
2. The account is debited. The lockup is 604800, 120, 120 or 86400 s for chains
   0 to 3 (table `0x4578a0`), and the end time saturates at `0x4679d0`.
3. An existing delegation gains the amount, and its lock restarts unless the
   keep-lock flag is set. A new one with the flag set is locked until now.
4. The validator's total gains the amount.
5. In the validator's delegator row, a new epoch first copies the current
   amount to the epoch minimum. A new row starts with a minimum of zero.

Overflowing sums saturate after a call to the reporter `0x4524e40`.

## What made the code match

- The map types sit in their own module, so they compile in another codegen
  unit and are inlined at ThinLTO time. The node keeps them in
  `base/src/l1_map`.
- Steps 3 to 5 are a separate inner function that takes `now` by reference.
- The delegation row declares the lock time before the amount.

These reproduce the compiled form. The original source may differ.

`delegate_core` in `src/node115-staking` already behaves this way, so the crate
is unchanged.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies.
- The map, ring, B-tree, time and allocator callees get no credit here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-11/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_11 -v
```

`--static` skips the rebuild and checks the saved body. Both modes check the
pointer slots, constants and source locations, and reject every single-byte
change outside relocations and every wrong destination. The full mode also
rejects 14 source edits.
