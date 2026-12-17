# RE-010 #3924: cancel wrappers and three string wrapper copies

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Nine complete FDEs, 3,255 bytes, all first-party.

| Wrapper | Direct | Other copies | Bytes |
|---|---|---|---|
| cancel | 0x2608d60 | 0x5208370, 0x5208530 | 383, then 436 each |
| cancel_by_cloid | 0x250f1e0 | 0x5132f80, 0x5133120 | 388, then 414 each |
| stream | | 0x514b920 | 253 |
| display_name | | 0x532fe80 | 264 |
| liquidator | | 0x5349c80 | 267 |

The timed router 0x55f99b0 calls 0x5208530 and 0x5132f80. The recording router 0x55faa80 calls
0x5208370 and 0x5133120. The other two copies of the three string wrappers are in
`RE-010-node115-router-request-wrappers`, `RE-010-node115-request-wrappers-2` and
`RE-010-node115-selection-collectors`.

## What the code shows

- A cancel request is a vector of plain rows and one byte. Rows are 16 bytes for cancel and
  20 bytes, aligned to 4, for cancel_by_cloid. The wrapper clones the request, and the inner
  function returns a 24-byte vector as reply 1.
- The direct copies clone without an overflow check on the byte count. The other copies have it,
  as a plain `Vec` clone does.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 3,255 bytes equal the node.
- Operands: 40. Direct callees must be FDE starts, and GOT slots are checked by content.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names are chosen here. They are not symbols from the node. Field names inside the rows and the
  32-byte status row are not established by this comparison.
- `rows::copy` and `text::copy` slice to the length in their own module. This removes the
  overflow check as in the direct copies. Why the node's copies differ is unknown.
- Callee bodies are stand-ins that keep the call boundary.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-cancel-wrappers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_cancel_wrappers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
