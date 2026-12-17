# RE-010 #3924: six more copies with the recording router's state layout

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Six complete FDEs, 2,515 bytes, all first-party.

| Function | Address | Bytes | Source |
|---|---|---|---|
| evm_guard | 0x58c1870 | 129 | RE-010-node115-fallible-handlers |
| asset_keys | 0x58c09b0 | 225 | RE-010-node115-asset-keys-285c210 |
| sub_account_owner | 0x54edd90 | 368 | RE-010-node115-user-abstraction |
| l1_vote | 0x5862770 | 526 | RE-010-node115-digest-votes |
| abci_vote | 0x5869610 | 526 | RE-010-node115-digest-votes |
| resolve | 0x55e9020 | 741 | `src/action-dispatch/tests/override_lookup/native.rs` |

## What the code shows

These functions read the same fields as their known copies, 0xb70 bytes further on. Together with
`RE-010-node115-recording-copies` this covers fields at 0x7c0, 0x7d0, 0xa18, 0xb9a, 0xd88, 0x3ca0,
0x3d98, 0x3e50, 0x3f08 and 0x42ad. Fields at 0x60, 0x90 and 0xb8 do not move.

`verify.py` takes each source, adds 0xb70 bytes to one padding field, and keeps the flags of the
source's own packet. `records.json` lists the shared flags and the digest of every source file.

The two vote wrappers call different hash functions (0x38d2920 and 0x38d2b00, 472 bytes each, with
the same instructions) and different trackers. `vote.rs` is the source of
`RE-010-node115-digest-votes` with one instance of each per vote kind.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 2,515 bytes equal the node.
- Operands: 17. Direct callees must be FDE starts, and GOT slots are checked by content.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Open

- sub_account_owner refers to a panic location in indexmap. The node's record is
  `indexmap/src/map.rs` 762:26, from a vendored copy. The public version built here gives 697:26.
  The function bytes are equal, but this data record is not reproduced.
- asset_keys needs the pass flags of its source packet. Why the node's build gives that order is
  not known.
- Names are chosen in the earlier packets. Callee bodies are stand-ins.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-recording-copies-2
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_recording_copies_2_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
