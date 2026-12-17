# RE-010 #3924: batch handler and linked-user handler

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Ten complete FDEs, 4,019 bytes. Five are first-party (2,052 bytes). Five are standard-library
generics instantiated for the batch row and are registered as the dependency rust-alloc (1,967 bytes).

| Function | Direct | Timed | Recording | Bytes each |
|---|---|---|---|---:|
| batch | 0x2cf02c0 | 0x5132c60 | 0x5132ab0 | 370, 420, 420 |
| batch `Vec::from_iter` | open | 0x5b30980 | 0x5b2fbd0 | 322 |
| batch `IntoIter::fold` | 0x2702b60 | 0x5865410 | 0x5862ce0 | 441 |
| linked | 0x2cfe960, open | 0x58c3680 | 0x58c3830 | 421 |

## Observed behaviour

- batch clones a vector of 80-byte rows. More than 10,000 rows give error 0x158. Otherwise each row
  is split into 24 and 56 bytes and passed to the row handler with the state, a copy of the user and
  the byte at +0x18. The reply has tag 0 and holds one 112-byte result per row; a failed row does not
  stop the batch.
- linked takes a user from +0x28 of the request and looks it up in the map at state +0x40a0
  (+0x4c10 in the recording copy). The entry must hold the caller. Otherwise the reply is error 0x16f
  with the text `Trading user is not linked to this user.` On success the named user goes to
  0x51d3200 with the state field at +0xb78 (+0x16e8) and the reply tag is 0xe.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address, all
  4,019 bytes equal the node.
- Operands: 56. Direct callees must be FDE starts, GOT slots are checked by content, and the error
  text is compared with the node's constant.
- CIE and CFI equal the node, and so do the exception tables of the iterator bodies.
- Builds: each router copy is compiled on its own and compared only with its own build. In one build
  a function symbol may stand for one address only.

## Open

- The direct `from_iter` at 0x231cae0 is 328 bytes; this source gives 322. It is not registered.
- The direct linked handler at 0x2cfe960 is 704 bytes and was not attempted.
- Row handlers 0x2c26ca0, 0x555d440 and 0x555f0d0 are stand-ins here, as is 0x51d3200.

## Assumptions

- All names are chosen here. They are not symbols from the node.
- Helpers sit in separate modules because the node's code shows them inlined late, after ThinLTO
  import: the refused vector leaves its three words in the error's unused bytes. The original module
  layout is unknown. `unit!` and `others` only keep those modules in their own codegen units.
- The lookup helper adds a call level. `search_tree` then exceeds the ThinLTO import limit and stays
  a call, as in the node.
- The direct copy clones through a slice and the other two through `Vec::clone`. The cause of that
  difference in the original is unknown.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-batch-and-link-handlers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_batch_and_link_handlers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
