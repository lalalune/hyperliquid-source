# RE-010 active outcome deployer row by address

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x420de90..0x420e14b, and is it
the inner function that the [address check](../RE-010-node115-exchange-outcome-deployer/)
at 0x420e470 needs? The [venue handler](../RE-010-node115-venue-handler/)
packet recorded its use at 0x2c5f650.

Result: 699 of 699 bytes in extent, 671 of 671 outside operands. The same
source also gives all 749 bytes of 0x420e470.

## Observations

* The tests, texts and map are those of 0x420e470. On success this function
  stores tag 0x1a2, the 20 address bytes at +8 and the row pointer at +0x20.
* Nothing is stored at +0x1c..+0x20 on success. On the path for a missing
  user, 26 error bytes are copied, up to +0x1c.
* The result is read and written with aligned 16-byte moves at +0x20 and up,
  so its type is 16-byte aligned.
* The active byte is read before the second error is built. The result is
  stored before that error is dropped.

## Inferences

* 0x420e470 is this lookup inlined, keeping only the address. This answers
  what follows the address in its inner value: padding, then the row.
* The padding has to be a named field in the probe. With a plain
  `(Address, &Deployer)` the same source gives 673 bytes. How the original
  keeps the padding is unknown.
* Each caller gets its own instance of the lookup through a const parameter.
  One shared instance inlined early gives 755 bytes for 0x420e470.
* All type, field and function names are inferred.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet, for both functions. Only 0x420de90 is recorded here. Every single-byte
change of the target is rejected. [bindings.json](bindings.json) lists the
operands.

No credit is claimed for callees. The error type has the size, alignment, tags
and an opaque drop, but not the variants of the target's. The ring search is a
stand-in.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-outcome-deployer-row/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-outcome-deployer-row && sha256sum -c MANIFEST.sha256)
```
