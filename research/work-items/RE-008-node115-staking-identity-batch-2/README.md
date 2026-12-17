# RE-008: node #115 staking identity, batch 2

Four complete signer-admission functions rebuilt from independent Rust and
compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `admit_narrow` | `0x4d907c0..0x4d909a3` | 483 | 12 | 435/435 |
| `admit_wide` | `0x4d909b0..0x4d90b93` | 483 | 12 | 435/435 |
| `known_user_narrow` | `0x55fedb0..0x55fefc4` | 532 | 5 | 512/512 |
| `known_user_wide` | `0x55feb90..0x55feda4` | 532 | 5 | 512/512 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- Both gates are one source form over two record layouts. The wide record has
  `0xb70` further bytes between the second map (`+0x3f0` in both) and the rows.
- The known-user stage takes the address by value. An agent resolves to its
  owner; a member of any row, or a key of the second map, resolves to itself.
  Anything else is error `0x5b` carrying the address.
- The three maps have the layout of `indexmap` 2.10.0, and that crate's own
  `get` and `contains_key` reproduce the lookup code.
- The error type is 112 bytes with 16-byte alignment, so some variant holds a
  128-bit value. With 8-byte alignment the gate's frame is 16 bytes too small.
- The listed sets are `LazyLock` values of 40 bytes. The source location at
  `0x64a7f90` is `library/std/src/sync/once.rs:219:20`.

## Not claimed

- `search` is an opaque ABI contract for `0x149e4b0`. The class getter, the
  active-validator lookup and the two statics are external declarations.
- The `indexmap` and `hashbrown` callees get no credit here; other packets
  already register them.
- The inline gate `0x2bdb230` (891 bytes) is not registered. The same source
  reaches the right size but differs in one branch: `cmp cl,1; jne` where the
  node has `test cl,1; je`.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Registration

`admit_wide` and both known-user stages are registered from this packet.
`admit_narrow` is not:
[RE-001-i3928-core-logic-wave1](../RE-001-i3928-core-logic-wave1/README.md)
reached `main` first with that match. It stays here because the wide gate is
the same source over another record layout.

## Reproduction

Needs the node artifact, rustc 1.95.0 and unpacked registry sources of
`equivalent` 1.0.2, `hashbrown` 0.15.4 and `indexmap` 2.10.0, whose digests
`verify.py` pins.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-2/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_2 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
jump tables, pointer slots, closure vtable and source location in the node, and
reject every single-byte change outside relocations and every wrong
destination. The full mode also rejects thirteen source edits.
