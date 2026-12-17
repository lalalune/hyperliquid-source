# RE-008: node #115 staking identity, batch 23

Three complete staking functions in the `c_staking` codegen unit, rebuilt from
independent Rust and compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `new_jail_vote_tracker` | `0x3c3a010..0x3c3a0a7` | 151 | 6 | 127/127 |
| `register_time` | `0x3c3a0b0..0x3c3a285` | 469 | 3 | 457/457 |
| `all_validators` | `0x3c3a290..0x3c3a3eb` | 347 | 1 | 343/343 |

All function, type, and field names are ours. Relocation bytes are masked, and
each target destination and `.rodata` constant is checked separately. Linked
bytes are not claimed equal.

## Observations

- `new_jail_vote_tracker` (`0x3c3a010`, 151 B): constructs a `JailVoteTracker`
  containing an empty `L1Map<Address, L1Map<Address, Moment>>` and a heap
  `String` initialized from the 17-byte `.rodata` literal `"jail vote tracker"`
  at `0x7bbed2`, dropping the map on allocation unwind.
- `register_time` (`0x3c3a0b0`, 469 B): looks up `user: &Address` in the
  `L1Map<Address, RegisterRow>` at `Staking + 0x288` (stride `0x30` B), extracts
  the leading 12-byte `Moment`, and maps `None` to `UserError::NoProfile`
  (discriminant `0x95`, `Result::Ok` tag `0x1a2`).
- `all_validators` (`0x3c3a290`, 347 B): chains the `BTreeSet<Address>` at
  `Staking + 0x2d8` with the keys of the validator profiles `L1Map` at
  `Staking + 0xd0` (`Profile` size `0x58` B) and collects them into a
  `BTreeSet<Address>` via `0x451d300`.

## Not claimed

- Callees marked `(contract)` in `probe.rs` / `verify.py` have opaque stand-in
  bodies and receive no credit here.
- Original source text, types, and field names remain unknown. Issue #3928 and
  the `identity` gate stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-23/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_23 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations (`927`) and every wrong
destination (`10`). The full mode also rejects `9` source edits.
