# RE-009 #3923 · Collection of the validator L1 votes that became ready (0x5b94490, 0x5b8b5a0, 0x50ee500)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no captured binary was run.
Task: the callees that [RE-009-i3923-abci-dec24-vote-step](../RE-009-i3923-abci-dec24-vote-step/README.md) left without a
matched body. They are not in the #3923 inventory. No gate changes.

## Result

| Function | FDE extent | Size | Relocations | Attribution |
| --- | --- | ---: | ---: | --- |
| Collector of the step `0x54cae80` | `0x5b94490..0x5b9471d` | 653 | 18 | `rust-alloc` |
| Collector of the recording step `0x54ca6b0` | `0x5b8b5a0..0x5b8b82d` | 653 | 18 | `rust-alloc` |
| Closure called by both | `0x50ee500..0x50ee7d3` | 723 | 15 | first-party |

All bytes outside relocations are equal, as are both exception tables and the closure's jump table. The closure has no
exception table, in the node and in the rebuild. `verify.py` checks the call from each step to its collector.

## What the closure does

For each vote and its signatures:

1. Skip a vote that is marked done (`+0x7c`) or whose expiry (`+0x70`) lies before the block time. An equal time is kept.
2. Search the signatures (`+0`) with the stakes (`+0x48`) and the validators for ready rounds (`0x3688520`).
3. Keep only round and digest of each ready row (`0x3d9bd70`). Both have no size here, so only the number of rows is left.
   If there is none, skip the vote.
4. Mark the vote done, then return a clone of it.

The vote is marked before the clone is made and before the step applies it. An apply that fails later is not retried.

## Findings about the source

- The L1 votes use the same tracker as the bridge, with unit types for round and digest. One generic function reproduces
  both conversions: it drops the two signer sets of a row one by one, which a function written for unit types does not.
- The check is a method of the vote record that returns a `bool`, and the list of ready rounds outlives the emptiness test.
  Three spellings of this form match. Forms that test inside the closure differ in registers, constants or branches.
- The iterator over the votes is not marked `inline(never)`. With that mark the loop in the collector is rotated.

These describe the source that reproduces the bytes. Another source may do so too.

## Limits

- The two collectors have equal bytes outside relocations and the same callees. Each comes from its own build, of the timed
  and of the recording state.
- The closure's build is the timed one. The recording build gives the same body.
- The clone of an outcome operation is the copy `0x510e650`; the step calls `0x566e8e0`. Both are registered.
- Names, stand-ins and unit count: see the limits of the linked packet.

## Reproduce

Needs the node artifact and rustc 1.95.0 (59807616e). [offline.log](offline.log) holds the output. The probe is the one of
the linked packet. It has no registry dependency and builds with an empty `CARGO_HOME`.

```sh
python3 -B research/work-items/RE-009-i3923-abci-dec25-vote-collector/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_abci_i3923_dec25_vote_collector_115.py
```
