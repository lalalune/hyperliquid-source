# RE-004 · staking ValidatorState MessagePack writer 0x36c7110 (p15, #11389)

Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. Component `staking`;
found on the vendored-crates p15 part list, where it was allocated by address.

## Result

One complete `.text` FDE, 0x36c7110..0x36c74d0 (960 bytes), newly registered: equal to the rebuild in all 912
bytes outside relocation fields, 922 raw-equal (`offline.log`). The census of `check.py` compares the compiled
body with every node FDE of 960 bytes and finds only 0x36c7110. Relocation fields stay masked.

## Source

The trading-state harness of [RE-004-i3908-p02g-order-core-pretty](../RE-004-i3908-p02g-order-core-pretty/README.md),
built unchanged with its own profile (`cargo build --release`, save-temps). The body is the derived
`Serialize` of `staking::ValidatorState` in `harness/l/src/body.rs` (fields `delegations: L1Map<User, Wei>`,
`hot_user`, `cold_user`). The same build also gives the 630-byte and 836-byte instances of this type, which
main already covers (0x36c74d0, 0x276c680, 0x36c7750, 0x51a88f0).

## Observations and limits

- The only caller is 0x41c36f8. The function calls the rmp writers 0x41982e0 and `write_str` 0x41c6610.
- The type and field names come from the earlier model. This packet adds no evidence for them beyond the equal
  code shape. It does not identify the writer type of the node.
- No gate changes.

```sh
python3 -B research/work-items/RE-004-p15-validator-state-writer/check.py --out $TMPDIR/vsw
python3 tools/run_tests.py --only tests/test_p15_validator_state_115.py
```
