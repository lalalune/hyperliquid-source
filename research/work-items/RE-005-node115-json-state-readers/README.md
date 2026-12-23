# RE-005 #3912 · Action tracker, staking, vote status and USDC contract JSON readers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

[RE-010-alt-trading-state-json-decoders](../RE-010-alt-trading-state-json-decoders/README.md)
rebuilt 834 JSON readers. Some of its types compiled to functions that differ
from the target in a few bytes. What is wrong with those types?

## Result

[Corrections](changes.patch) to the types of that packet give eight more
complete functions, 23,787 bytes. All 21,859 bytes outside relocation fields
agree. So do the exception tables and the frame records.

| Address | Bytes | Function | Correction |
| --- | ---: | --- | --- |
| 0x408c260 | 8,764 | `deserialize_struct` of `Staking` | Period if absent |
| 0x4050b60 | 6,117 | `deserialize_struct` of `ActionTracker` | `vtr` is the inner record |
| 0x4013a70 | 3,933 | `deserialize_struct` of `L1VoteStakes` | `vas` is a type around the map |
| 0x3fa23f0 | 1,961 | `struct_variant` of `SetUsdcEvmContract::Link` | Order of variants |
| 0x289ae20, 0x3678c30 | 753 each | `QuorumStatus<DestinationAndUsd>` | Name and key |
| 0x289b1a0, 0x36784f0 | 753 each | `QuorumStatus<UserAndUsd>` | Name |

This packet registers one window, 0x3fa23f0, 1,961 bytes. 0x4013a70 and the four
`QuorumStatus` readers were registered by other packets first. They are compared
here without a second claim. 0x408c260 and 0x4050b60 match as well, but had no window when this
packet landed because another worker had reserved them.

Observations:

* `Staking.epoch_duration_seconds` is 3,153,600,000 if absent. That is 100
  years of 365 days. The earlier source had 3,600.
* The variants of `SetUsdcEvmContract` are in the order `l`, `L`, `i`, `d`, `b`,
  `o`. The list at 0x64926f8 and the tags stored by 0x46ad600 agree with it.
* `ActionTracker` has `eti`, `vtr`, `qre` and `sta`. `vtr` is read as a struct
  (0x3f86a60), and `sta` by 0x4013a70. `L1VoteStakes` has `vas` and `qsf`.
* The value that a bridge vote settles is `UserAndUsd` or
  `DestinationAndUsd`. The length of the name is an immediate operand.

Inferences: `vas` is a newtype around the map. With the bare map the function has
3,945 bytes, and with a newtype of another field it also differs. The name
`ValidatorStakes` is ours. If `vtr` has the newtype `VoteTracker`, 0x4050b60 has 6,152
bytes. Another user of the same map by value is needed, as in the node. Also
inferred are the Rust names `Disable`, `Block`, `Linked`, `Initial` and `Open`
of the other variants, taken from the earlier packet. The target has only the
one-letter names.

## Method

[build.sh](build.sh) copies the source of the earlier packet, applies the patch
and compiles it twice for the second reader crate with 12 codegen units.
Nothing is run. [replay.py](replay.py) reads strings, switch tables, vtables
and panic locations through the operands of the target. Each callee must have one
address in each reader crate. Nine functions of other packets are compared
again without a claim, among them the readers of the `Q` and `N` tags.

Rejected: 3,600 seconds and exchanged types (tests), and four codegen units (0x3fa23f0
differs). `Leverage` (0x420aa40, 687 bytes) differs in one byte. The target
passes the address of an error to its drop, this source the value. The reader of
`vtr` (0x3f86a60, 4,347 bytes) differs in length. Neither is claimed.
The set reader 0x3fca6f0 and the first `UserAndUsd` reader (0x1ee94c0) also differ from this
source. Only their addresses are used.

read.rs line 570 of the target is line 597 in 1.0.154. This is the known
release difference (`RE-002-node115-deps-wave-json-version`).

## Commands

```sh
P=research/work-items/RE-005-node115-json-state-readers
python3 -B $P/replay.py                     # offline, from records.json
bash $P/build.sh work/a && bash $P/build.sh work/b
python3 -B $P/replay.py work/a work/b
python3 tools/run_tests.py --only tests/test_json_state_readers_115.py
```

## Limits

Relocated functions only: no linked node and no equality of a whole crate. The
components are an attribution by type, not by symbol.
