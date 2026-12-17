# RE-010 #3924: sixteen more timed and recording router copies

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Sixteen complete FDEs, 4,444 bytes, all first-party. Four are called by the timed router
0x55f99b0, and twelve by the recording router 0x55faa80.

| Wrapper | Source packet | Timed | Recording | Bytes |
|---|---|---|---|---|
| deployer_send_to_evm | evm-handlers | | 0x534bc00 | 140 |
| schedule_cancel | evm-handlers | | 0x532fcd0 | 171 |
| agent_set_abstraction | empty-key-handlers | 0x53451d0 | 0x5345130 | 147 each |
| agent_enable_abstraction | empty-key-handlers | 0x4e2b210 | 0x4e2b170 | 149 each |
| system_approve_builder_fee | signer-and-transfer-handlers | | 0x534b490 | 170 |
| convert_to_multi_sig | signer-and-transfer-handlers | | 0x58c2a80 | 276 |
| approve_builder_fee | signer-and-transfer-handlers | | 0x58c12e0 | 304 |
| modify | single-order-handlers | | 0x5208890 | 218 |
| system_bole | system-bole-layout | | 0x543a9c0 | 284 |
| user_set_abstraction | user-abstraction | | 0x5344df0 | 408 |
| user_portfolio_margin | user-abstraction | | 0x58c1fc0 | 414 |
| user_dex_abstraction | user-abstraction | | 0x58c1c80 | 415 |
| l1_vote | recording-copies-2 (vote.rs) | 0x5862560 | | 526 |
| abci_vote | recording-copies-2 (vote.rs) | 0x5869400 | | 526 |

## What is new

The sources are unchanged files of the named packets. They matched the direct copies, or for the
votes the recording copies. These
copies were registered before through masked twins. The windows were retired because the mask
hid different callees. Here nothing is masked:

- Every copy is a build of its own, as crate `timed_ref` or `recording_ref`.
- Each of the 25 operands is set to its stated address, and then all 4,444 bytes equal the node.
- In one build a function symbol may stand for one address only.

## What is compared

- Direct callees must be FDE starts, and GOT slots are checked by content.
- CIE and CFI equal the node. None of these FDEs has an exception table.

## Assumptions

- The sources keep the state layout of the direct copies. These functions read no state field
  that moves in the recording layout, so the bytes do not show the longer field.
- Callee bodies are stand-ins that keep the call boundary. The different callees of the router
  copies are not compared here.
- Names come from the source packets. They are not symbols from the node.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-recording-copies-3
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_recording_copies_3_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
