# RE-010 #3917: `Bridge2` JSON reader 0x40b5b20 and its three `VoteTracker` readers

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison; neither ELF is executed.

## Result

| FDE | Bytes | Raw equal | Relocation fields | Function |
|---|---:|---:|---:|---|
| `0x40b5b20..0x40b9ccc` | 16,812 | 15,682 | 299 | `serde_json` 1.0.154 `StrRead` `deserialize_struct`, derived `Bridge2` visitor inlined |

It is equal outside relocation fields and the only window registered here. The record model is that of
`RE-010-alt-trading-state-json-decoders` with its `second` feature.

The same model also rebuilds four callees with equal bytes outside relocation fields: the three `VoteTracker` readers
0x3f80c30 (4,352 B, deposit votes), 0x3f83c50 (4,192 B, withdrawal finalized votes) and 0x3f84de0 (4,207 B, validator set
finalized votes), and `DedupSortedIter<EthEventId, UniqueKeyState<..>>::next` at 0x3655f00 (967 B).
`RE-010-node115-signature-tracker-json` registered them on main first, so this packet doesn't.

## What was missing

Observations in the target.

* The reader keeps `finished_deposits_data` and `finished_withdrawal_to_time` drops around an out-of-line 938-byte
  `dying_next` (0x390f750, 0x390b960), and an 849-byte drop for `dvs`. `RE-010-i3917-bridge2-third-reader` found the same
  in the MessagePack reader.
* The three `VoteTracker` readers do not leave the result pointer in RAX. The two signature tracker readers called from
  the same function, 0x40f88e0 and 0x3fe4f20, do (`mov rax, rbx` before the epilogue).
* In 0x40b5b20 the error slot of the colon parser is `[rsp+0x780]` for the three `VoteTracker` fields and `[rsp+0x140]`
  for the two signature tracker fields.

Inference. A function without the RAX copy is local to its codegen unit, so the `VoteTracker` reader sat in the unit of
the code that calls it, and the signature tracker reader did not. With derived readers for both types the harness
gave 16,812 bytes too, but with two stack slots exchanged (0x40 and 0x1f0 bytes) and the three readers 3 bytes too long.
Marking `VoteTracker::deserialize` `#[inline]` puts it into the caller's unit and removes every difference.

The harness therefore differs from the earlier one in two build devices: `VoteTracker` has the derived reader
written out with `#[inline]`, and `bridge::run` walks the maps by value whose `dying_next` stays out of line. Whether the
node's source has an inline hint, or its crate layout has the same effect, is not established. Neither changes the
behaviour of a reader.

## Checks

`census.py` runs the operand check of `RE-010-alt-trading-state-json-decoders/census.py`: direct callees and GOT functions must
be FDE starts, constants must have equal bytes, and all jump-table arms must reach the same labels. First-party
credit needs the record's own field names among the equal constants. `--verify` also rejects a flipped byte. Two clean builds agree
(`offline.log`).

## Limits

* Callee bodies are not part of these windows. The map readers called here are 1,726 to 1,733 bytes in the node and 2,431 to
  2,568 in this harness, where `visit_seq` and `visit_map` are inlined; the node's bodies have their own windows.
* The unit counts say how helpers share units in this harness. They are not a claim about the node's setting. `Bridge2` needs 12
  units here; with 16 units it is 17,240 bytes, although 0x3f83c50 and 0x3f84de0 match only then.
* Field and type names follow the earlier packet, with its limits. No gate changes.

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3917-bridge2-json-reader
sh $p/build.sh work/bridge2-json
python3 -B $p/census.py --verify --rebuild work/bridge2-json/units12
python3 -B tools/run_tests.py --only tests/test_bridge2_json_reader_115.py
```

`--write OBJDIRS` reselects the windows and `--register` files them.
