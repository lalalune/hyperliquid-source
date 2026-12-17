# RE-010 #3924: vote handler, event log function and event drop code

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Eight complete first-party FDEs, 3,581 bytes:

| start | bytes | what |
| --- | --- | --- |
| 0x2c02dd0, 0x54f2b10 | 691 each | vote handler, direct and timed copies |
| 0x3fbb2a0 | 384 | event log function |
| 0x2c97170, 0x5631820, 0x44e1250, 0x51c1890, 0x5b1c630 | 363 each | drop code of the event |

The window for 0x2c02dd0 belongs to `RE-007-node115-dex-registry-vote-event` and the one for 0x44e1250 to
`RE-001-i3925-vaults-deposit-output-drop`. Both landed first. This packet registers the other six (2,527 bytes).

## Observed behaviour

- The vote handler rejects an amount (vote +0x28) of 0xccccccccccccccc (`u64::MAX / 20`) or more with
  error 0x154 and the amount.
- It passes the votes at state +0xba0, the vote, the caller, the table at +0x3f08 and the 12-byte time
  at +0x60 to 0x44d7b10. That returns an error, nothing, or 32 bytes.
- With the 32 bytes it takes the price at +0x4c0 of the first element of the vector at state +0x7c0. An
  empty vector panics through `unwrap` with error 0x156. It builds an event from the amount and the price,
  both divided by 1e6, and the word at vote +0x20. It calls 0x3fbb2a0 with the byte at state +0xb9b, a
  one-element vector holding the vote's 20 bytes from +0x30, the time, the 32 bytes and the event.
- 0x3fbb2a0 reads neither the time nor the 32 bytes. It drops the event and the vector and returns. In this
  binary it logs nothing.
- The event is 176 bytes. Its drop code separates 24 tags and a rest. The jump tables give the strings and
  the one vector held by each tag.

## What is compared

- Text: every FDE extent is exact. With each operand set to its stated address, all bytes equal the node.
- Operands: 91. Direct callees must be FDE starts and GOT slots are checked by content. The float constants,
  the panic text, the error vtable (size 112, alignment 16, drop and `Debug` entries) and all six jump
  tables are compared by content.
- CIE, CFI and the exception tables equal the node.

## Finding for other handlers

The rebuild matches only if LLVM sees the body of the log function. It then knows that the 32 bytes are never
read and passes its first copy of them. With a bare declaration the handler is 751 bytes instead of 691.

## Open

- The panic location at 0x648b990 holds the original path, line and column. It is placed, not compared.
- 0x44d7b10 (registered elsewhere), the error's drop code 0x44e0810 and its `Debug` code 0x46ef6d0 are only
  referenced.
- All names are guesses. Plain fields of the event tags other than the first are unknown. `u64` stands for
  "nothing to drop". `V24` stands for one or more last tags with one string.
- The three drop copies 0x44e1250, 0x51c1890 and 0x5b1c630 are placed here because they drop the same type.
  Their callers are not action-dispatch functions as far as known.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-vote-event-handlers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_vote_event_handlers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
