# RE-010 #3924: forwarding handler and amount handler

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Six complete first-party FDEs, 3,816 bytes.

| Function | Direct | Timed | Recording | Bytes each |
|---|---|---|---|---:|
| forward | 0x29414e0 | 0x54363a0 | 0x5436600 | 604 |
| set_amount | 0x285e890 | 0x51533e0 | 0x5153140 | 668 |

## Observed behaviour

- forward clones an 80-byte request and passes it on with the state and the caller. The first 56 bytes
  are an optional pair: an optional string with one byte, and an optional string. The other 24 bytes
  are copied. The callee's 112-byte result becomes the payload of reply tag 4, so an error from the
  callee is a successful reply here, not a failed one.
- set_amount resolves the asset number at +0x18 of the request. A result of the second kind gives
  error 0x174 with its index. The text at +0 may have at most 100 bytes, otherwise error 0x158. The
  text is parsed to a 16-byte decimal and converted to `f64`; a failed conversion gives error 0xaf.
  The index, the number and a copy of the caller go to the next function. Success has reply tag 0xe.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address, all
  3,816 bytes equal the node.
- Operands: 42. Direct callees must be FDE starts and GOT slots are checked by content.
- CIE and CFI equal the node, and so does the exception table of forward. set_amount has none.
- Builds: each router copy is compiled on its own and compared only with its own build. In one build
  a function symbol may stand for one address only.
- Flags: `--emit=link` with `true` as the linker, so that std takes part in ThinLTO. With
  `--emit=obj` the string clones in forward stay calls (471 bytes). Nothing is linked.

## Open

- The meaning of both requests is not established. The names are descriptive guesses.
- The callees 0x2c2e230, 0x556caa0, 0x556d0b0, 0x2c2f930, 0x556fdf0 and 0x556f580, the three GOT
  functions and the error drop glue 0x42320d0 are stand-ins here.
- `Error` lists invented owned variants. They only keep its drop glue a call; their tags and types
  are not read from the node. Tags 0xaf, 0x158 and 0x174 and the 112-byte size are.
- The types of the 24 copied bytes in forward are unknown.

## Assumptions

- The length check and the number conversion sit in a separate module because the node's code shows
  them inlined late, after ThinLTO import: the refused text leaves its pointer in the error's unused
  bytes. The original module layout is unknown.
- The result of the last call in set_amount is bound to a name. The node writes the reply tags 0xe and
  0xf in separate blocks; with `?` on the call LLVM merges those two stores.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-forward-and-amount-handlers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_forward_and_amount_handlers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
