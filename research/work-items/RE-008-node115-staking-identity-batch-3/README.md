# RE-008: node #115 staking identity, batch 3

The complete active-validator check rebuilt from independent Rust and compared
with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `is_active_validator` | `0x36c8430..0x36c8776` | 838 | 3 | 826/826 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The check reads the epoch at `+0x58`, finds that epoch's snapshot, and
  compares every validator's 20-byte signer. It does not stop at a hit.
- Both maps hold either a ring or a B-tree. Snapshot rows are 56 bytes in the
  ring; validator rows are 104 bytes, with the signer at `+0x40`.
- The function builds a full error and then drops it, returning only a
  boolean. A missing snapshot is `0x9b` with a zero second word; an absent
  signer is `0x2b`. A source returning `Result`, reduced by `is_ok`,
  reproduces this.
- The epoch is copied to the stack before the lookup. Passing it by value
  reproduces the copy; borrowing the field gives 822 bytes instead.

[staking-validator-snapshot-lookup-115](../staking-validator-snapshot-lookup-115/README.md)
established the behaviour earlier. `SnapshotStore::is_active_validator` in
`src/node115-staking` already implements it, so the crate is unchanged.

## Not claimed

- The ring search `0x4551810`, the B-tree step `0x37c5530` and the error drop
  `0x36dae30` are opaque ABI contracts with placeholder bodies. They get no
  credit here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-3/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_3 -v
```

`--static` skips the rebuild and checks the saved body. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects eleven source edits.
