# RE-010 #3924: token key selectors, oracle wrappers and spot send

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Ten complete FDEs, 2,773 bytes.

| Function | Addresses | Bytes each | Attribution |
|---|---|---:|---|
| token_keys | 0x245b670, 0x5434c30, 0x59d9710 | 220 | first-party |
| token_keys, set insert inlined | 0x2a1eb80 | 257 | first-party |
| oracle wrapper | 0x273fdb0 direct, 0x534bc90 timed | 208 | first-party |
| spot_send wrapper | 0x245b750 | 354 | first-party |
| `core::iter::try_process` | 0x2785b80, 0x50f9720, 0x50fba80 | 362 | `rust-core` |

First-party bytes are 1,687. The three collectors carry a `dependency` tag.

## What the code shows

- `token_keys` returns a set with one token key. The token is the optional index at context
  +0x80. Without it the result is error 0x10a. The error value is built and dropped even when
  the index is present, as `ok_or` does.
- The oracle wrapper passes its request on and returns the 24-byte result as reply 0xc.
- `spot_send` checks the account class (error 0x185) and refuses destination, token or amount
  text of 101 bytes or more (error 0x158). It parses the destination into a 20-byte address
  (error 0xbb) and passes the word at +0x68 as an optional value that is always present.
- The collectors match `RE-010-node115-selection-collectors`, with a four-word iterator.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 2,773 bytes equal the node.
- Operands: 44. Direct callees must be FDE starts, GOT slots are checked by content, and
  `_Unwind_Resume` is resolved through its PLT stub.
- CIE and CFI equal the node, and so do the seven exception tables.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.
  0x2a1eb80 and 0x245b670 use two copies of the set drop, so 0x2a1eb80 has a build of its own.

## Assumptions

- Names of functions, requests and fields are chosen here. They are not symbols from the node.
- `keys_call` goes through a local function around `BTreeSet::insert` to keep that call.
- The 24-byte oracle result is written as a B-tree map. Its real type is not established.
- The class gate, the first length check and the address parse sit in their own module, so that
  ThinLTO inlines them late. Inlined early, the first comparison is `cmp 0x64; jbe`.
- `ParseError` only models one pointer whose table starts with a drop function.
- Callee bodies are stand-ins that keep the call boundary.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-token-selectors
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
