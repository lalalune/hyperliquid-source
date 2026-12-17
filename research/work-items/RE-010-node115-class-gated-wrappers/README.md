# RE-010 #3924: wrappers gated on the account class

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Fourteen complete FDEs, 5,832 bytes, all first-party.

| Wrapper | Direct router | Timed router | Recording router | Bytes |
|---|---|---|---|---|
| class_transfer | 0x239d920 | 0x534b0f0 | 0x534b280 | 241, then 387 each |
| usd_send | 0x2457b20 | 0x59d7b80 | 0x59d7d80 | 397, then 497 each |
| sub_transfer | (known, 0x23994a0) | 0x5344a10 | 0x5344c00 | 487 each |
| sub_spot_transfer | (known, 0x285e5c0) | 0x534aef0 | 0x534acf0 | 506 each |
| deploy | | 0x52563e0 | 0x52562e0 | 248 each |
| send_asset | | 0x59d99d0 | 0x59d97f0 | 472 each |

## What the code shows

- The account map is at 0x968, or 0x14d8 in the recording layout. A missing account is replaced
  by a lazily initialised default, the static at 0x64fd9b0. The default is forced even when the
  account exists. The direct router calls 0x2a8a770 for this; the other copies have it inline.
- The account class at 0x3c has five values. The last one is allowed when the byte at 0x7b8 is
  set. The first three are always allowed. The fourth is allowed when the byte at 0x7b9 is set.
  Otherwise the reply is error 0x185.
- The bytes at 0x7b8 and 0x7b9 do not move in the recording layout. The field at 0x7c0 does
  (`RE-010-node115-recording-copies`). So the extra 0xb70 bytes lie between them.
- class_transfer first refuses amounts of `u64::MAX / 20` or more with error 0x154.
- usd_send copies the destination before it checks the length of the amount, and frees the copy
  if that check fails.
- send_asset parses the destination, and refuses texts of 101 bytes or more with error 0x158.

Comparing the class as an enum matters. With an integer the compiler tests the class before the
0x7b9 byte, and no tried integer form gave the node's order.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 5,832 bytes equal the node.
- Operands: 112. Direct callees must be FDE starts, and GOT slots are checked by content. The
  `once.rs` 219:20 location is decoded and compared.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names are chosen here. They are not symbols from the node.
- The closure table at 0x64aa698 is compared by drop slot, size and alignment. Its two functions
  must be FDE starts, but they are not compared here.
- `gate.rs` is a separate module because the node's code looks like a late inline. The node's real
  module structure is unknown.
- Callee bodies are stand-ins or undefined symbols that keep the call boundary.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The direct and recording
copies differ from the timed one by `--cfg`.

```sh
p=research/work-items/RE-010-node115-class-gated-wrappers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_class_gated_wrappers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
