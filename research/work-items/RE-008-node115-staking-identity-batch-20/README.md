# RE-008: node #115 staking identity, batch 20

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `change_delegation` | `0x3c34fd0..0x3c35a0e` | 2622 | 21 | 2538/2538 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- Both modes first refuse a validator that is not in the active map (`0x95`),
  then a missing epoch (`0x9b`).
- Delegating refuses a disabled profile (`0x10c`) unless the request's no-lockup
  bit is set. It then needs the validator's `+0x288` row (`0x95`), and refuses if
  that row's flag is set (`0x10c`), whatever the bit says.
- The balance offered for delegation is the account's wei less the wei waiting to
  leave, and never below zero.
- After a validator undelegates from itself, its `+0x288` flag is set if no
  self-delegation is left or if less than `+0x308` is left. The missing case is
  tested on its own, so it also applies when the minimum is zero.

`src/node115-staking/src/delegation.rs` already follows this last rule, including
the missing case; this packet confirms it and changes nothing there.

## Not claimed

- Functions marked "contract" in `probe.rs` or in the plan have opaque or
  stand-in bodies, and get no credit here.
- The node tests the profile byte at `+0x50` for `== 1`. No `bool` form we tried
  compiles to that test, so the probe uses a `u8`. The real type is unknown.
- The crate keeps the profile flag and the `+0x288` flag in one row, so it cannot
  express a disabled profile whose `+0x288` row is missing. The node refuses that
  with `0x10c`; the crate would answer `0x95`.
- The shared exit for the two `0x95` refusals is written as a labelled block. The
  original source may use another form.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-20/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_20 -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-staking/Cargo.toml
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 14 source edits.
