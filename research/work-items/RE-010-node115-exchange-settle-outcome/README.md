# RE-010 settle an outcome, then its fallback outcome

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDEs 0x55d4150..0x55d4412 and
0x55d4420..0x55d46e2? Their behavior was first recorded in the
[outcome handlers](../RE-010-node115-outcome-handlers/) packet.

Result: both bodies, 706 bytes each (1,412), 662 of 662 outside operands each.
One source macro produces both.

## Observations

| Step | Effect |
| --- | --- |
| price not finite, below 0 or above 1 | error 0x191, `invalid settlement price` |
| lookup 0x3c08e50 on the field at +0xd8 fails | its error is returned |
| settle the outcome at the price with the given details | status byte, 0x25 is success |
| lookup gave another outcome and the first status is 0x25 | settle that one at 0.0 with empty details |
| last status is 0x25 | result tag 0x1a2 |
| otherwise | set the byte at +0x2a8, report `impl_outcome.rs` 355:50, add a nonzero user to a set, error 0x155 |

* The two bodies differ in the settle callee (0x5552cc0, 0x5551d00) and in the
  offset of the set (+0xb78, +0x16e8). Nothing else differs but branch and
  operand displacements.
* A failure of the second settlement does not undo the first in this body.
* The lookup is given the price in xmm0, and 0x3c08e50 reads it.
* The details string is freed on the two early errors and on unwind. Otherwise
  the first settle call takes it.

## Inferences

* All type, field and function names are inferred.
* The user arrives as `&&Address`. Without it the copy of the address is
  placed elsewhere. This is a property of the probe, not proof of the original
  signature.
* The zero test reads a stack copy of the user, and the insertion is given a
  second copy. Plain copies are merged by the compiler: 688 bytes in place of
  706. The probe keeps them apart by pairing one with a byte and the other
  with an unused word. These pairs are stand-ins for an unknown source form.
  They are not evidence for fields of the node.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected. The price limit,
the error text and the report location are read from the target.
[bindings.json](bindings.json) lists the operands.

No credit is claimed for callees. The settlement, lookup, report and insertion
bodies in the probe are stand-ins.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-settle-outcome/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-settle-outcome && sha256sum -c MANIFEST.sha256)
```
