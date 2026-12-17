# RE-010 validator-signed action vote

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDEs 0x54ccef0..0x54cd43f and
0x54cd440..0x54cd98f? The [global vote](../RE-010-node115-exchange-global-vote/)
packet describes the same steps at another site, inside 0x2bf00f0.

Result: one generic function compiles to both, 1,359 of 1,359 bytes in extent
and 1,219 of 1,219 outside operands in each.

## Observations

* The first copy works on a larger record. Its chain byte is at +0x170a and its
  epoch at +0x4ad0, against +0xb9a and +0x3f60 in the second. The copies also
  call different functions to apply the action: 0x5397b50 and 0x538cd30.
* Chain 3 selects the panel at 0x64efc80, every other chain 0x64efcb0.
* A signer needs a place on the panel or an active validator key (0x36ca5b0).
  With neither, the result is error 0x95.
* Actions 10, 31, 84, and 73 with byte +8 equal to 1 vote through 0x53d6c50.
  All others vote with the panel unchanged.
* An action that does not pass returns `Ok(false)`. One that passes has its
  round cleared first (0x5375fa0, or 0x53d6b30 for the four special actions).
  Then a clone of it is applied. An error from that step is returned, and the
  cleared round is not restored here.
* The caller location 0x64a7f50 reads `impl_global.rs` 974:46.

## Inferences

* Both arms move the voter, the action and the borrowed parts of the record
  into a closure, in field order. The panel is passed to it as an argument.
* 0x53d6c50 and 0x53d6b30 run a step on a panel with both threshold words
  zeroed. This follows the global vote packet. Their bodies are not rebuilt.
* All names are inferred, as are the types that only pass through. The payloads
  of `Action` and `Error` are placeholders. Only their sizes, alignment, tags,
  niches and the flag of variant 73 matter to the compared code.

## Two linked drop copies

The source has one drop function for `Action`. The target calls 0x5639630 at
four places and 0x53dbda0 at offset 0x517. Both FDEs are 779 bytes with the same
227 instructions, and differ only in relative operands. They look like two
linked copies of one function. Their callees were not compared.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and corruption
controls of the [three bodies](../RE-010-node115-exchange-three-bodies/) packet.
Every single-byte change of either target body is rejected.
[bindings.json](bindings.json) lists the 35 operands of each copy.

The probe is compiled as a program, so its functions are private to it and are
called directly. `true` stands in for the linker, and nothing is run. As a
library, seven of those calls go through the GOT and each body is 1,366 bytes.
That build is kept as a control.

Functions marked `Contract` in [main.rs](probe/main.rs) are stand-ins. They fix a
calling convention and whether the callee can unwind. No callee gets credit, and
the contents of the source locations and the closure vtable are not compared.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and no dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-validator-action/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-validator-action && sha256sum -c MANIFEST.sha256)
```
