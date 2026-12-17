# RE-010 #3924: two callers of the event log

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Four complete first-party FDEs, 2,105 bytes:

| start | bytes | what |
| --- | --- | --- |
| 0x2c037a0, 0x54f3980, 0x54f3b50 | 464 each | ledger transfer, direct, timed and recording copies |
| 0x54f2840 | 713 | vote handler, recording copy |

The text amount handler 0x23989e0 calls 0x2c037a0. The other two copies of the vote handler are in
`RE-010-node115-vote-event-handlers`.

## Observed behaviour

- The ledger transfer refuses with error 0x108 while the byte at state +0x42ac is set.
- It calls 0x2a82ea0 (0x54df920 timed, 0x54e03e0 recording) with the state, 0, the user, the inverted flag and
  the amount, and returns its error.
- It logs a one-element vector with the user, the 12-byte time at state +0x60, a 32-byte hash and an event with
  tag 13 that holds the amount divided by 1e6 and the flag.
- The hash comes from 0x421dc00 with the byte at state +0xb9a, the words at +0x28 and +0x8 and 0 if the
  32-bit tag at state +0 is 1. Otherwise it is zero.
- The recording router's state has its log at +0x7c0, and later fields sit 0xb70 bytes further on. It logs
  through 0x51fb310, which keeps the entry. The direct and timed routers use 0x3fbb2a0, which drops it.

## What is compared

- Text: every FDE extent is exact. With each operand set to its stated address, all bytes equal the node.
- Operands: 48. Direct callees must be FDE starts and GOT slots are checked by content. Float constants, the
  panic text and the error vtable are compared by content.
- CIE, CFI and the exception tables equal the node.

One source matches all copies. The recording build only selects the other state layout and the log with rows.

## Open

- 0x51fb310 is a stand-in here. It takes the arguments as the node's function does: a closure owns the users
  and the event, borrows the time and the hash, and runs only while the log is on.
- 0x421dc00 and the three inner transfers are stand-ins.
- The panic location at 0x648b990 is placed, not compared.
- All names are guesses.
- The hash is computed in a function that takes the option and the byte. As a method of the state the text is the
  same, but the exception table of at least one copy differs.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. The verifier reuses
`RE-010-node115-vote-event-handlers/verify.py` and `RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-event-log-callers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_event_log_callers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
