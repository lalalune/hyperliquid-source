# RE-008: node #115 staking identity, batch 9

The inline copy of the signer-admission gate, rebuilt from independent Rust and
compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `admit_inline` | `0x2bdb230..0x2bdb5ab` | 891 | 16 | 827/827 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- This is the gate `0x4d907c0` of batch 2 with the known-user lookup
  `0x55fedb0` inlined. Types, field offsets, error codes and check order are
  the same.
- Batch 2 left it open over one branch: the node has `test cl,1; je`, the
  earlier source gave `cmp cl,1; jne`. Writing the flag test as
  `or_listed as u8 != 0` gives the node's form. A plain `or_listed` still
  fails, and is kept as a source control.
- That spelling only reproduces the compiled form. The original expression is
  unknown.

`admit_signer` in `src/node115-staking` already behaves this way, so the crate
is unchanged.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque bodies.
- The `indexmap` and `hashbrown` callees get no credit here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact, rustc 1.95.0 and the three crate sources pinned by
batch 2.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-9/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_9 -v
```

`--static` skips the rebuild and checks the saved body. Both modes check the
pointer slots, jump table and source location, and reject every single-byte
change outside relocations and every wrong destination. The full mode also
rejects twelve source edits.
