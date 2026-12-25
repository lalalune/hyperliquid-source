# RE-009 #3923 · One step of the vote trackers (0x54cae80)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no captured binary was run.
Task: the open #3923 inventory entry `0x54cae80`. No gate changes.

## Result

| Function | FDE extent | Size | Equal outside relocations | Relocations |
| --- | --- | ---: | ---: | ---: |
| `vote_step` | `0x54cae80..0x54cb646` | 1,990 | 1,886/1,886 | 26 |

The exception table and both jump tables (the step, and the vote kind of the inlined clone) are equal too.

## What the function does

The second argument selects one of four steps:

| Step | Work |
| ---: | --- |
| 0 | Collect the bridge vote rounds that became ready (`0x36879a0`), then credit each one (`0x54ee070`) |
| 1 | If the validator L1 vote tracker is enabled, collect the votes that are neither done nor expired and have enough support; mark them done; apply a clone of each (`0x50d3f40`) and drop an error |
| 2, 3 | Prune one of the two hash signature trackers (`0x5afa5d0`, `0x5afa3b0`) |

An error of one applied vote does not stop the loop.
[RE-009-i3923-l1-vote-recheck-115](../RE-009-i3923-l1-vote-recheck-115/README.md) and
[RE-009-i3923-deposit-recheck-credit-115](../RE-009-i3923-deposit-recheck-credit-115/README.md) describe the same steps
from the disassembly.

## Limits

- The vote collection `0x5b94490` and its closure are matched from the same probe in
  [RE-009-i3923-abci-dec25-vote-collector](../RE-009-i3923-abci-dec25-vote-collector/README.md). Two callees had no byte
  window on 2026-12-25: the in-place collection `0x3d5e200` and the apply function `0x50d3f40`. Their role follows from the compiled call at the same place, not from a matched body. `verify.py`
  lists all destinations.
- Names are ours. The state holds only the fields that this function reads; everything between them is filler.
- `probe/outside.rs` declares callees without their behaviour. `probe/error.rs` only supplies the number of error codes,
  418. The outcome operation is a stand-in with the same tags.
- The unit count reproduces the node's inlining and says nothing about its real unit layout.

## Reproduce

Needs the node artifact and rustc 1.95.0 (59807616e). [offline.log](offline.log) holds the output.

```sh
python3 -B research/work-items/RE-009-i3923-abci-dec24-vote-step/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_abci_i3923_dec24_vote_step_115.py
```

The probe has no registry dependency and builds with an empty `CARGO_HOME`. The declarations in `probe/jem` replace the
jemalloc build.
