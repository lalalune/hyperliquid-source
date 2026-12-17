# RE-001 | Which copy of each lock helper does a scope use?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3906. Static reads only.

The inlined lock scopes call helpers that each compilation unit owns
privately, so one symbol has several addresses. [Placement wave 2](../RE-001-i3906-foundation-relocations-wave2/)
left those fields open. This packet places 994 of them in 65 scopes, with
155 still open. Raw-equal bytes rise from 153,386 to 156,942 of 157,427.
No window becomes equal in full.

## Rule

The four units are described from helper functions. No scope operand is used
for them.

| Unit | Pop destructor | TLS destructor | Display adapter | Private vtable | Collector |
| --- | --- | --- | --- | --- | --- |
| 1 | 0x156f3b0 | 0x15b6ca0 | 0x14ce760 | 0x63fa498 | 0x153fc80 |
| 2 | 0x26e2610 | 0x26a05d0 | 0x2600610 | 0x6433888 | 0x2343b10 |
| 3 | 0x4787f20 | 0x4780330 | 0x4769f70 | 0x6496410 | 0x477d230 |
| 4 | 0x4ecd950 | 0x4e39190 | 0x582a220 | 0x64b0ec0 | 0x5b6f7f0 |

- The scope takes the unit whose matched 515-byte Pop destructor is nearest.
- The TLS destructor and Display adapter are read from that destructor.
- A Debug adapter needs the exact compiler symbol of its own matched record
  and the same private `fmt::Write` vtable as the unit's Display adapter.
- The four [matched collectors](../RE-002-node115-lock-order-link/README.md)
  are paired with the destructors in address order. Taking the closest
  collector would choose 0x477d230 for unit 4, which is wrong.
- A remaining constant is read from a different scope of the same packet and
  unit. All such scopes must agree and the scope itself is excluded.

Predictions are complete before any scope is compared. All 994 agree with the
target. Moving each by eight bytes fails. Each of the 910 helper fields also
rejects the address from the unit two places away.

## Limits

The nearest-destructor and address-order rules were chosen after seeing the
layout of this artifact. They are locality heuristics and not proof of the
original unit boundaries. Two application calls per scope stay masked,
because the probe supplies its own payload there. 0x29b30c0 is left out since
wave 2 uses a table read from it. The source and compiler objects are those
of the packets listed in [records](records.json) and did not change.

```sh
python3 -B research/work-items/RE-001-node115-alt-lock-local-placements/rebuild.py
python3 -B -m unittest discover -s tests -p test_node115_alt_lock_local_placements.py
```

[offline.log](offline.log) is the raw output of the two commands above. The placed fields are predictions
from this artifact's layout, not the output of a link; see the policy note at the top of that log.
