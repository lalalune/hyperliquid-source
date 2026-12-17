# RE-010 #3924: seven request wrappers and the liquidator key selector

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Eight complete FDEs, 2,437 bytes, all first-party.

| Function | Direct | Timed | Bytes each | Behaviour |
|---|---|---|---:|---|
| display_name | 0x2392200 | 0x532ff90 | 264 | refuses names of 101 bytes or more with error 0x158, then clones the name |
| sub_spot_transfer | 0x285e5c0 | | 280 | error 0x108 if the byte at +0x42ac is set, error 0x185 unless both account classes pass |
| sign_validators | 0x296e160 | 0x58c2cc0 | 321 | clones a request holding a B-tree map and 80 plain bytes |
| l1_status | 0x2b91050 | 0x58c1540 | 334 | error 0x2c unless the user is in the set at +0xdb8, then stores clock and status in the map at +0x3988 |
| liquidator_keys | 0x285e480 | | 319 | same length check, looks up the DEX by name and returns a one-element key set |

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 2,437 bytes equal the node.
- Operands: 28. Direct callees must be FDE starts, and GOT slots are checked by content. Both
  references to `alloc/src/collections/btree/map.rs:306:46` are decoded in the node and in the
  object.
- CIE and CFI equal the node, and so does the exception table of liquidator_keys. The other seven
  have no exception table.

The two l1_status copies have different text. The timed copy returns its output pointer in `rax`,
and the direct copy does not. The source therefore writes them as two functions: one returns a
`Reply`, the other takes the output slot as an argument. Why the original differs is unknown.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names follow the router arms in the dispatch packets. They are not symbols from the node.
- `len().min(101) == 101` gives the node's `cmp 0x65; jb`. A plain comparison gives
  `cmp 0x64; jbe`. The original expression is unknown.
- The last byte of the l1_status payload is a `bool`. The node's 36-byte option slot needs a spare
  value somewhere in the entry; that it is this byte is a choice.
- Callee bodies are stand-ins that keep the call boundary.
- `Error` has stand-in owned variants.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-request-wrappers-2
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_request_wrappers_2_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
