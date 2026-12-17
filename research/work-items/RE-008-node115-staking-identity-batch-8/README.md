# RE-008: node #115 staking identity, batch 8

The complete entry point for the validator register and change-profile action,
rebuilt from independent Rust and compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `validator_action` | `0x2c77640..0x2c77ba5` | 1,381 | 10 | 1,341/1,341 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal. The function's own
caller location is `l1/src/exchange/impl_user.rs:195:40`, so the window is
registered under `exchange`, not `staking`.

## Observations

- The unregister arm is refused here with `0x92`, before any other check.
- A user outside the allowed set is refused with `0x98`, unless the set is open.
- Register, in order: chain 0 (`0x92`); amount too large (`0x154`). If the
  amount or the requirement is not zero: delegations disabled (`0x10c`), no
  native token (`0x10a`), below the requirement (`0x145`), balance too small
  (`0x10b`).
- Change, in order: a new signer that differs from the current one and is not
  permitted (`0x155`); an IP address on chain 0 (`0x92`). Both come before the
  lifecycle function `0x3c3d480` sees the action.
- After a successful registration with a nonzero amount, the user delegates to
  itself. If that fails, the error is dropped and the registration stands.

## Crate changes

In `src/node115-staking`, `ValidatorLifecycleState`:

- `submit_profile_change` is new. It makes the two change checks above, then
  runs the existing lifecycle step. The chain check was missing before, and the
  signer check came after the commission limit and the profile rules.
- `register_live` and `register_live_at` now report success when the delegation
  to self fails. They used to return its error. This corrects the statement
  "The caller forwards errors" in
  `RE-008-node115-staking-crate-map/live-registration/README.md`: the node drops
  the error at `0x2c77b7e` and then writes the success tag at `0x2c77a50`. The
  saved comparison in that packet used the old behavior.

## Not claimed

- Functions marked "contract" in `verify.py` have placeholder bodies.
- The meanings of the padding between the named fields are unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact, rustc 1.95.0 and a C linker.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-8/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_8 -v
```

`--static` skips the rebuild and checks the saved body. Both modes check the
caller location and pointer slots, and reject every single-byte change outside
relocations and every wrong destination. The full mode also rejects twelve
source edits.
