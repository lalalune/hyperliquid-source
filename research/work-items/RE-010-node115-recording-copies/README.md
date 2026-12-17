# RE-010 #3924: wrapper copies called by the recording router

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Thirteen complete FDEs, 3,617 bytes, all first-party. The router at 0x55faa80 calls them.

| Wrapper | Address | Bytes | Source packet |
|---|---|---|---|
| gov_vote | 0x59d79e0 | 196 | router-request-wrappers |
| link | 0x58c06e0 | 232 | router-request-wrappers |
| finalized | 0x58c39e0 | 234 | router-request-wrappers |
| csigner | 0x5aad630 | 247 | router-request-wrappers |
| sign_validators | 0x58c2e10 | 321 | request-wrappers-2 |
| l1_status | 0x58c1690 | 334 | request-wrappers-2 |
| start_fee_trial | 0x5133510 | 391 | fee-trial-sub-account |
| sub_account_modify | 0x4d527c0 | 306 | fee-trial-sub-account |
| evm_user_modify | 0x532fc60 | 104 | evm-handlers |
| finalize_evm_contract | 0x50a5ce0 | 177 | evm-handlers |
| update_isolated_margin | 0x514d960 | 351 | margin-handlers |
| update_leverage | 0x514ba20 | 322 | margin-handlers |
| twap_cancel | 0x543ac80 | 402 | single-order-handlers |

## What the code shows

The state type of this router has another layout. Fields at 0x60, 0x90 and 0xb8 keep their
offsets. Fields from 0x7c0 up are 0xb70 bytes further on: the mode byte is at 0x170a instead of
0xb9a. So something between 0xc0 and 0x7c0 is 0xb70 bytes longer. Which field grows, and what it
holds, is not established here.

The packet has no Rust file of its own. `verify.py` takes the sources of the packets above and adds
0xb70 to the length of one padding field in each state type. It also removes the assertions
that state the old offsets. `records.json` has the digest of every source file.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 3,617 bytes equal the node.
- Operands: 32. Direct callees must be FDE starts, and GOT slots are checked by content. The two
  `unwrap_failed` locations are decoded and compared.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names are chosen here or come from the earlier packets. They are not symbols from the node.
- Callee bodies are stand-ins or undefined symbols that keep the call boundary. The assumptions
  of the source packets also apply.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-recording-copies
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_recording_copies_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
