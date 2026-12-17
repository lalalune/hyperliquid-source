# RE-008: node #115 staking identity, batch 12

Two core staking functions, rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `signer_key` | `0x36ca5b0..0x36ca93b` | 907 | 2 | 899/899 |
| `reward_rate` | `0x3c38360..0x3c3854e` | 494 | 10 | 454/454 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- **`signer_key`** finds a validator's 32-byte key by its signer address. A
  missing epoch gives `0x9b`, and an unknown signer gives `0x2b`. The scan never
  stops early, so the last matching validator wins.
- **`reward_rate`** returns nothing without a stake snapshot for the round. It
  returns zero if the supply is absent or zero, or if the stake sum overflows.
  Otherwise, with `x = 0.015 / max(sqrt(staked / supply), 0.015)`, the rate is
  `(x - x * x / 2)` divided by the number of steps in a year.

The float constants are data, so `verify.py` compares the compiler's copy with
the node's.

## What made the code match

Both were near misses for a long time: one had two constant loads swapped, the
other 146 differing lines. They match once the map iterator (without an inline
hint) and the rate formula sit in modules of their own. They then compile in
other codegen units and are inlined at ThinLTO time. The original module layout
is unknown.

`src/node115-staking` already behaves this way, so the crate is unchanged.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies.
- The map and sum callees get no credit here.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-12/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_12 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
constants, and reject every single-byte change outside relocations and every
wrong destination. The full mode also rejects 13 source edits.
