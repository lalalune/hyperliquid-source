# RE-010 #3924: class-gated transfer handler, direct copy

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

One complete first-party FDE, 0x283ca00, 495 bytes. The direct router 0x2bdbaa0 calls it.

## Observed behaviour

- The handler gets the caller's account from 0x2a8a770. If the class byte at +0x3c is 4 and the flag
  at state +0x7b8 is clear, the reply is error 0x18a.
- The request's first word is an index. An index at or past the length at state +0xb8 gives error
  0xfa with the index. The second word is an amount. An amount of 0xccccccccccccccc (`u64::MAX / 20`)
  or more gives error 0x154 with the amount.
- It then fills a 200-byte record on the stack: tag 0 at +0, tag 3 at +0x10, the index at +0x20, the
  amount at +0x28, tag 0 at +0x30, the caller at +0x88, the request's 20 bytes from +0x10 at +0x9c and
  tag 0 at +0xb0. 0x2bfd360 gets the state and this record.
- On success the handler frees the returned buffer and replies with tag 0xe. On an error it compares
  the caller with the 20-byte constant at 0x7c87ef (all 0x22). If they differ, it calls 0x4200d90 with
  0 and the caller and ignores the result. The error is returned unchanged.

## What is compared

- Text: the FDE extent is exact. With each operand set to its stated address, all 495 bytes equal the node.
- Operands: 9. Direct callees must be FDE starts, GOT slots are checked by content, and the two reads
  of the address constant are checked for offset and content.
- CIE, CFI and the exception table equal the node.

## Open

- The timed and recording copies 0x5869130 and 0x5868ec0 (611 bytes each) are not registered. They
  look the caller up in the table at +0x968 and fall back to the lazily built default at GOT slot
  0x64e71a8. With that lookup the same source gives the right length, but 61 bytes differ because the
  block that selects the default sits after the lazy call instead of before it.
- 0x2a8a770, 0x2bfd360 and 0x4200d90 are stand-ins here.
- All names are guesses. So are the record's tags beyond the values listed above. Its size follows
  from the stack frame.

## Assumptions

- `refused`, `run` and `build` are generic over closures only to keep rustc from inlining them before
  LLVM. With plain helpers the flag test becomes `cmp byte, 0` and the two address copies change. The
  original code must have some form that rustc leaves to LLVM, but this comparison does not show which.
- `UnsafeCell` around the third tagged field only fixes the field order that rustc chooses.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-gated-transfer-handler
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_gated_transfer_handler_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
