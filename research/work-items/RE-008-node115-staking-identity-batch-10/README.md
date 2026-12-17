# RE-008: node #115 staking identity, batch 10

Three core staking functions, rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `validate_profile` | `0x3c3a700..0x3c3adf5` | 1781 | 10 | 1741/1741 |
| `enqueue` | `0x36cb770..0x36cba51` | 737 | 13 | 685/685 |
| `lock_account` | `0x3c3f420..0x3c3f599` | 377 | 7 | 349/349 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- **`validate_profile`** runs the field checks `0x469b540`, then walks the
  validators at `+0xd0` and skips the user's own row. Within each row the order
  is: signer equal to the other validator, or the other signer equal to the
  user (`0x137`); same IP (`0x133`); same signer (`0x134`). A signer already in
  the map at `+0x1e8` also gives `0x134`.
- **`enqueue`** rejects a sixth pending withdrawal with `0x143`, and a pending
  total above the balance with `0x142`. The row matures after 300 s on chains 1
  and 2, and after 604800 s otherwise.
- **`lock_account`** does nothing unless option byte `+0x29` is set. It then
  creates the account row if needed and locks it for 300 s on chains 1 and 2,
  and for 31557600 s otherwise. Six call sites reach it through slot
  `0x64e7870`.
- Both time sums saturate at chrono's latest time (`0x4679d0`).

The durations and the latest time are data, so a wrong value leaves the code
unchanged. `verify.py` therefore compares the compiler's copy with the node's.

## Copy order after the time add

Batch 7 left one detail open: which half of the 12-byte time is copied first
after the saturating add. `enqueue` and `lock_account` now reproduce the node's
order. The order is a scheduler tie-break. It followed the lifetimes of nearby
locals, not the form of the copy. The probe keeps the checked sum in a local
and reads it by reference. The original expression is unknown.

## Crate

`validate_profile` and `enqueue` already behave this way in
`src/node115-staking`. The lock was missing and is now
`WithdrawalQueueState::lock_long_term`.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies.
- The map, time and allocator callees get no credit here.
- The meaning of option byte `+0x29` beyond this use is unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-10/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_10 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
pointer slots, constants and panic location, and reject every single-byte
change outside relocations and every wrong destination. The full mode also
rejects 18 source edits.
