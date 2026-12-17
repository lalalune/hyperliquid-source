# RE-010 #3924: order batch handler and validator vote handler

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Six complete first-party FDEs, 4,590 bytes.

| Function | Direct | Timed | Recording | Bytes |
|---|---|---|---|---|
| orders | 0x2e41890 | 0x59d68f0 | 0x59d6660 | 585, 648, 648 |
| vote | 0x285eb90 | 0x58c32f0 | 0x58c2f60 | 903 each |

## Observed behaviour

- orders clones an 88-byte request and passes it on with the state and the caller. The callee returns
  a vector of 112-byte results, which becomes the payload of reply tag 0. The request holds a vector
  of 56-byte rows at +0, an optional record at +0x18 and eight bytes at +0x50. A row ends with a
  17-byte block at +0x24 and two bytes at +0x35. The record holds a vector of 32-byte elements, one
  word and 20 bytes.
- vote first looks the caller up in the set at state +0xdb8 (+0x1928 in the recording copy). A
  missing caller gives error 0x2c. It then builds a 54-byte signer value with an absent 32-byte part
  and the caller as the 20-byte part, and passes it to GOT slot 0x64e6a30 with the request, the state
  fields at +0xba0 and +0x3f08, the set and a 12-byte time from +0x60. If the result holds an entry
  of 64 and 32 bytes, a follow-up function gets the state, both parts and the time read before the
  call. The reply tag is 0xe whether or not an entry was completed.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address, all
  4,590 bytes equal the node.
- Operands: 35. Direct callees must be FDE starts and GOT slots are checked by content.
- CIE and CFI equal the node, and so do the exception tables of orders. vote has none.
- Builds: each router copy is compiled on its own and compared only with its own build. In one build
  a function symbol may stand for one address only.

## Open

- 0x283cc50, 0x5869820 and 0x5869b50 (812 bytes each) have the same follow-up with a 32-byte part
  from GOT slot 0x64e6478 and no caller check. This source gives the right length and all
  instructions, but two 16-byte stores are swapped. They are not registered.
- The callees 0x2c28f20, 0x5561980, 0x55650b0, 0x2c00e90, 0x54ee070 and 0x54ee690 and the GOT
  function 0x64e6a30 are stand-ins here.
- The names `Row`, `Kind`, `Entry` and their parts are guesses. Sizes and offsets are read from the code.

## Assumptions

- The direct copy of orders does not check the clone sizes for overflow. The source clones through a
  slice there and through `Vec::clone` elsewhere, as in `RE-010-node115-batch-and-link-handlers`. The
  cause of that difference in the original is unknown.
- `pair` is declared before `extra` and `word` before `list`, because the node clones and stores them
  in that order. rustc places them behind the larger fields.
- `others` only keeps std search code in separate codegen units.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-order-batch-and-validator-vote
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_order_batch_and_validator_vote_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
