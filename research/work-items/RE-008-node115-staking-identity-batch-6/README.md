# RE-008: node #115 staking identity, batch 6

One complete staking function rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `stake_rows` | `0x3dd9480..0x3dd99d3` | 1,363 | 12 | 1,315/1,315 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The function collects one 40-byte row per validator: the 32-byte key, then a
  saturating sum of that validator's stakes. Rows keep the map's order.
- The sum's caller location is `l1/src/staking.rs:325:64`, at both call sites.
- An empty map gives an empty vector without allocating.
- The body is the standard library's `Vec::from_iter` with the staking closure
  inlined. It matches only in a ThinLTO build. Without it, the compiler keeps a
  call to the allocator shim, and the body is 1,361 bytes.

`rollup_validator_stakes` in `src/node115-staking` already behaves this way, so
the crate is unchanged.

## Not claimed

- Functions marked "contract" in `verify.py` are opaque here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact, rustc 1.95.0 and a C linker.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-6/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_6 -v
```

`--static` skips the rebuild and checks the saved body. Both modes check the
source location and pointer slots, and reject every single-byte change outside
relocations and every wrong destination. The full mode also rejects six source
edits.
