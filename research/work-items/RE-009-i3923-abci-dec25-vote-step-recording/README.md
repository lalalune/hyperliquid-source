# RE-009 #3923 · Vote tracker step, recording copy (0x54ca6b0)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no captured binary was run.
No gate changes.

## Result

| Function | FDE extent | Size | Equal outside relocations | Relocations |
| --- | --- | ---: | ---: | ---: |
| `vote_step`, recording state | `0x54ca6b0..0x54cae76` | 1,990 | 1,886/1,886 | 26 |

The exception table and both jump tables are equal too.

## Finding

This is the function of [RE-009-i3923-abci-dec24-vote-step](../RE-009-i3923-abci-dec24-vote-step/README.md), compiled for a
second state layout. The same source matches both with one constant changed: every field after the block time lies
`0xb70` bytes later. That is the size of the recorder which `0x548ce30` inserts at `+0x7c0` of the state
([RE-008-abci-box-layouts-115](../RE-008-abci-box-layouts-115/README.md)).

Three callees differ from the timed copy: the bridge credit `0x54ee690`, the vote collection `0x5b8b5a0` and the apply
function `0x50d3530`. The vote collection is matched from the same probe in
[RE-009-i3923-abci-dec25-vote-collector](../RE-009-i3923-abci-dec25-vote-collector/README.md). The apply function had no byte
window on 2026-12-25 and is identified by its place in the code only.

## Limits

- The third copy `0x2beecd0` has the timed layout, so its bytes outside relocations equal those of `0x54cae80`. Only its
  callees differ. It is not claimed here: this probe has no separate evidence for it.
- The limits of the linked packet on names, stand-ins and unit count apply.

## Reproduce

Needs the node artifact and rustc 1.95.0 (59807616e). [offline.log](offline.log) holds the output. The probe is the one of
the linked packet with the feature `recording`. It has no registry dependency and builds with an empty `CARGO_HOME`.

```sh
python3 -B research/work-items/RE-009-i3923-abci-dec25-vote-step-recording/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_abci_i3923_dec25_vote_step_recording_115.py
```
