# RE-010 #3917: JSON writer of the eight-variant event record, 0x51cbc40

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison; neither ELF is executed.

## Result

| FDE | Bytes | Raw equal | Relocation fields | Function |
|---|---:|---:|---:|---|
| `0x51cbc40..0x51ccb5e` | 3,870 | 3,514 | 101 | derived `Serialize` of the event enum, `serde_json` 1.0.154 compact writer into `Vec<u8>` |

Equal outside relocation fields, one window.

## Observations

* The function switches on the first word: a value with the sign bit set selects a variant, anything else is variant 3. So
  one variant (`LedgerUpdate`) starts with a `Vec` whose capacity niche holds the tag.
* Each arm writes `{"Variant":{` through 0x50a3510 and then named fields. The strings, in declaration order of the switch:

| Tag | Variant | Fields |
|---:|---|---|
| 0 | `CDeposit` | `user`, `amount` |
| 1 | `Delegation` | `user`, `validator`, `amount`, `is_undelegate` |
| 2 | `CWithdrawal` | `user`, `amount`, `is_finalized` |
| 3 | `LedgerUpdate` | `users`, `delta` |
| 4 | `ValidatorRewards` | `validator_to_reward` |
| 5 | `Funding` | `deltas` |
| 6 | `GossipPriorityAuctionRestart` | `slot_id`, `previous_winner`, `end_gas` |
| 7 | `CreateSubAccount` | `user`, `sub_account`, `name` |

* `serialize_entry<str, u64>` (0x5077210, 492 B) calls an out-of-line `itoa` writer, 0x50fc010.

## What was missing

An earlier harness gave 3,870 bytes with one difference: the `GossipPriorityAuctionRestart` arm copied the 16-byte
`Compound` before `SerializeStructVariant::end`, which also moved two other stack slots. LLVM drops that copy only if it knows
that none of the three field writers captures the `Compound`. With a single user of the `u64` formatter, it was inlined into
`serialize_entry<str, u64>` (806 B), which then was too big to be imported, so its argument attributes stayed unknown. Two more
`u64` users in the harness keep the formatter out of line, as in the node, and the copy goes away.

## Limits

* `Address`, `Amount` and `Delta` are stand-ins. This function only passes pointers to them to out-of-line field writers,
  so their encodings are not established here. Offsets, sizes and capacity niches are. Those callee bodies are not
  part of this window, and the names of the enum and of its payload types are not in the target strings read here.
* `Row`, `Batch` and `Tail` are build devices that give shared field writers a second caller. They are not claims about the node.
* The component follows the function's only inventory lead (`bridge`, `RE-001-node115-function-owners`). The enum covers staking, ledger,
  funding and auction events as well, so its owning crate is not proved. No gate changes.

## Checks

`census.py` runs the operand check of `RE-010-alt-trading-state-json-decoders/census.py`: callees and GOT functions must be FDE starts,
the 26 constants must have equal bytes, and all jump-table arms must reach the same labels. The window is selected only if all eight variant
names are among the equal constants. `--verify` rejects a flipped byte. Two clean builds agree (`offline.log`).

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3917-bridge-event-writer
sh $p/build.sh work/event-writer
python3 -B $p/census.py --verify --rebuild work/event-writer/objects
python3 -B tools/run_tests.py --only tests/test_bridge_event_writer_115.py
```
