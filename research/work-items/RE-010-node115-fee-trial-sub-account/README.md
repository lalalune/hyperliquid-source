# RE-010 #3924: start-fee-trial and sub-account-modify wrappers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Four complete FDEs, 1,394 bytes, all first-party.

| Wrapper | Copies | Bytes |
|---|---|---|
| start_fee_trial | 0x2385530, 0x51336a0 | 391 each |
| sub_account_modify | 0x285d1a0, 0x4d52680 | 306 each |

## What the code shows

- start_fee_trial returns error 0x91 when the state byte at 0xb9a is 3. It returns error 0xea
  when the user is a key of the map at 0x3ca0: no entries means no, one entry is compared
  directly, and more use the hash 0x4717440 and the lookup 0x3ed25b0. It then resolves the user
  through 0x4716880 and calls 0x3c18390 with the clock at 0x60.
- sub_account_modify clones a 44-byte request, an optional name at 0 and a user at 0x18, and calls
  0x366b0d0 with the state field at 0x3c58.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 1,394 bytes equal the node.
- Operands: 16. Direct callees must be FDE starts, and GOT slots are checked by content.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names are chosen here. They are not symbols from the node.
- In the node the hash call gets the caller's user pointer, while the lookup gets a local copy.
  The stand-in hash reads the key without keeping its address, which gives the same code. The
  body of 0x4717440 is not compared here.
- Declaring the user before the name gives the node's copy order. The declaration order itself is
  an inference.
- Callee bodies are stand-ins or undefined symbols that keep the call boundary.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-fee-trial-sub-account
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_fee_trial_sub_account_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
