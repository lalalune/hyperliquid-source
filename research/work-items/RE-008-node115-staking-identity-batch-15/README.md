# RE-008: node #115 staking identity, batch 15

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `jail_signer` | `0x3c35a10..0x3c35fdb` | 1483 | 28 | 1371/1371 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The function walks the chain's protected validators and looks up each one's
  profile. It stops at the first whose signer is the signer to jail. A missing
  profile is skipped; its error `0x95` is built and dropped.
- If there is such a validator, the check at `0x3c377b0` can refuse the jailing,
  and the function returns with nothing changed.
- Otherwise the signer joins the jailed set (`+0x180`). If a deadline was given,
  the jailed-until row (`+0x1a8`) keeps the later of the old and new deadlines.
- The function also forces a lazy static at `0x64f01c0` and does not read it. Its
  purpose is unknown.

`src/node115-staking` is unchanged. `validator_lifecycle.rs` already models the
protected check. `jail_validator` in `jailing.rs` is a simpler model: it takes
the result of the check as an argument and does not do the profile lookup.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies, and
  get no credit here.
- The set iterator's stand-in is padded so that it stays out of line. The set
  insert repeats the standard library's layers.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-15/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_15 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 11 source edits.
