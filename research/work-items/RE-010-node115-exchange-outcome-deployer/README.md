# RE-010 active outcome deployer check

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x420e470..0x420e75d? Its
behavior was recorded by the [deployer packet](../RE-010-node115-exchange-deployer/)
and is modelled in `src/exchange/src/outcome.rs`.

Result: 749 of 749 bytes in extent, 721 of 721 outside operands.

## Observations

| State | Result |
| --- | --- |
| user not in the map at +0x140 | error 0x191, `not an outcome deployer` |
| user present, byte at +0x4c of the row is 0 | error 0x191, `not an active outcome deployer` |
| otherwise | tag 0x1a2, then the 20 address bytes |

* The map is a tree or a sorted ring. Tree rows take 0x50 bytes, ring entries
  0x68. The tree is searched inline, the ring through 0x4554ae0.
* Both errors are built before their test and dropped when the test passes.
  This is `ok_or`, not `ok_or_else`.
* Only 26 bytes of an error are copied to the result, at +2..+0x1c.

## Inferences

* An inner function returns a larger success value that begins with the
  address, and the outer one keeps only the address. In the result the larger
  value starts at +8 and the bare address at +2. Moving one to the other
  inside one stack slot joins the bytes +2..+0x1c. Without the inner value the
  whole 0x70-byte error is copied (640 bytes). The neighbor 0x420db30 stores
  an address at +8 of the same kind of slot and then moves it to +2.
* In the probe that value is the address, four bytes and the row reference. An
  address followed by a reference alone gives 701 to 705 bytes. The
  [row lookup](../RE-010-node115-exchange-outcome-deployer-row/) at 0x420de90
  shows that the four bytes are padding. This probe fills them from the row
  only to have a defined value.
* All type, field and function names are inferred.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected. Both texts are read
from the target. [bindings.json](bindings.json) lists the operands.

No credit is claimed for callees. The error type has the size, tags and an
opaque drop, but not the variants of the target's. The ring search is a
stand-in.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-outcome-deployer/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-outcome-deployer && sha256sum -c MANIFEST.sha256)
```
