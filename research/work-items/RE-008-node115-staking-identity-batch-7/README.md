# RE-008: node #115 staking identity, batch 7

One complete staking function rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `undelegate` | `0x4221510..0x4221a8e` | 1,406 | 25 | 1,306/1,306 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- Refusals come in this order: no delegation, or less than the request
  (`0x10d`); still locked (`0x10e`); too little left (`0x145`). The last two
  apply only under the checked rule.
- The refund is the amount actually removed, added with saturation.
- The delegator's epoch minimum becomes the new balance in a new epoch, and the
  smaller of the two in the same epoch.
- Rows that reach zero are removed, and then any map left empty.
- Each saturating step reports a source line from `l1/src/qtys/` when it clamps.

`undelegate_core` in `src/node115-staking` already behaves this way, so the
crate is unchanged. It keeps validator totals in a separate map; the node drops
the total with the validator's last delegator.

## Copy order after the saturating time add

After the fallback to `NaiveDateTime::MAX` at `0x4679d0`, the node copies the
12-byte time with its first 8 bytes first. Batch 10 reproduces this order in
the withdrawal queue insert `0x36cb770`, and explains it. Batch 11
matches the delegate function `0x4221f40`, which was also blocked by it.

## Not claimed

- Functions marked "contract" in `verify.py` have placeholder bodies.
- The meaning of the refunded account's second field is unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact, rustc 1.95.0 and a C linker.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-7/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_7 -v
```

`--static` skips the rebuild and checks the saved body. Both modes check the
source lines and pointer slots, and reject every single-byte change outside
relocations and every wrong destination. The full mode also rejects twelve
source edits.
