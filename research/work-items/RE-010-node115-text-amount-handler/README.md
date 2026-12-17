# RE-010 #3924: handler with a text amount, direct copy

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

One complete first-party FDE, 0x23989e0, 607 bytes. The direct router 0x2bdbaa0 calls it.

## Observed behaviour

- The request starts with a string. More than 100 bytes give error 0x158 with a pointer to the string.
- 0x44c83f0 parses the text into a number and an optional 20-byte address. Its errors are returned.
- With an address, 0x2c00d20 gets the state, the caller and that address and returns the account to act for,
  which replaces the caller. Its errors are returned.
- The account class comes from 0x2a8a770, byte +0x3c. Class 4 needs the flag at state +0x7b8. Classes 0 to 2
  pass. Any other class needs the flag at state +0x7b9. A refusal is error 0x185.
- 0x2c037a0 gets the state, the account, the number and the request's byte at +0x40. Success replies with tag 0xe.

## What is compared

- Text: the FDE extent is exact. With each operand set to its stated address, all 607 bytes equal the node.
- Operands: 4. Direct callees must be FDE starts and the GOT slot is checked by content.
- CIE and CFI equal the node. The function has no exception table.

The stand-in for 0x2c00d20 only reads the two addresses, like the node's function. If it hides that from LLVM,
the rebuild copies the parsed address once more and has 637 bytes.

## Open

- The callees are stand-ins here. The timed and recording routers have no copy of this size. Their versions
  are not identified here.
- All names are guesses.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-text-amount-handler
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_text_amount_handler_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
