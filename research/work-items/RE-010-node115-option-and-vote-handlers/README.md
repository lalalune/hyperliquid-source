# RE-010 #3924: option handler and vote handler

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Six complete first-party FDEs, 3,234 bytes.

| Function | Direct | Timed | Recording | Bytes each |
|---|---|---|---|---:|
| set_options | 0x2bde430 | 0x54a6c40 | 0x54a6e70 | 557 |
| vote | 0x2399040 | 0x53445f0 | 0x5344800 | 521 |

## Observed behaviour

- set_options takes a user from +2 of the request and looks it up in the map at state +0xa18
  (+0x1588 in the recording copy). A missing user gives error 7, which carries that user. The 20 bytes
  at +0xa0 of the record must equal the caller; otherwise the error is 0x11. If the 20 bytes at +0x8c
  equal the named user, the optional booleans at +0 and +1 of the request are stored at +0xb5 and
  +0xb6. If they differ, nothing is stored and the result is still success.
- vote clones the request (a ring-or-tree map and two words). It passes the clone to the function in
  GOT slot 0x64e50e8 with the state field at +0x3f08 (+0x4a78) and the byte at +0xb9a (+0x170a). An
  error there is the reply. It then calls slot 0x64e50f0 on the same field. If that returns 1, it
  calls 0x3688f90 on the field at +0xc90 (+0x1800) and drops any error. The reply tag is 0xe.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address, all
  3,234 bytes equal the node.
- Operands: 30. Direct callees must be FDE starts and GOT slots are checked by content. The panic
  location of vote is compared by path text, length, line and column (btree/map.rs:306:46).
- CIE and CFI equal the node. Neither function has an exception table.
- Builds: each router copy is compiled on its own and compared only with its own build. In one build
  a function symbol may stand for one address only.

## Open

- The meaning of both requests is not established. The names are descriptive guesses.
- 0x3688f90, the two GOT callees and the error drop glue (0x2c94f00, 0x5630000) are stand-ins here.
- `Error` lists invented owned variants. They only keep its drop glue a call; their tags and types
  are not read from the node. Tags 7 and 0x11 and the 112-byte size are.
- The element type of the vote map is known by size only: 32-byte keys and 72-byte values.

## Assumptions

- The record's user is read through a getter that returns it by value. The node's frame has a second
  20-byte slot for it, and a direct field comparison does not reproduce that slot.
- `others` and the extra clone and drop users only keep library code in separate codegen units.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-option-and-vote-handlers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_option_and_vote_handlers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
