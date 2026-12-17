# RE-010 token action wrapper

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x2c6bbf0..0x2c6bed9, and when
does it run its inner action 0x2c3d2e0 without the steps around it?

Result: 745 of 745 bytes in extent, 693 of 693 outside operands.

## Observations

* The function returns error 0x10a when the byte at exchange +0x80 is zero.
  Otherwise the token is the word at +0x88.
* 0x2a8a770 gives a record for the user. Its byte at +0x3c is called the mode
  here.
* Mode 4 runs only the inner action when the byte at +0x7b8 is one. Any other
  mode does so when it is below 3 or when the byte at +0x7b9 is set.
* Otherwise 0x239e390 can refuse the user. Then 0x2a88af0, the inner action
  and one closing call follow in that order. The closing call is 0x2a88380 for
  mode 4 and 0x2a83ef0 for mode 3.
* An error of 0x2a83ef0 goes to 0x2aae850 and is not returned. The result is
  that of the inner action, even when it is an error.
* 0x2a88380 receives the location `impl_abstraction.rs` 279:28 at 0x644d840.
* Three direct calls reach this function: 0x2bdc460, 0x2c0fb5f and 0x2c17b6f.

## Inferences

* The slot passed by address to 0x2a88af0 is 24 bytes, although only a zero
  word is written to it. LLVM orders stack slots by uses per byte, and an
  8-byte slot lands elsewhere. The probe uses `Option<(u64, u64)>`.
* The wrapper takes the skip test and the action as closures. A `bool` read
  in the test body gives different tests of +0x7b9.
* The byte at +0x7b8 is compared with one, so it is not a plain `bool` in the
  probe. With `bool` the compiler tests bit 0 and 2 instructions differ. The
  related function 0x2c3c800 does test bit 0 of it. Its real type is unknown.
* All type, field and function names are inferred.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected.
[bindings.json](bindings.json) lists the operands. The location's contents
differ by design, since it names the probe's own file.

No credit is claimed for callees, which are stand-ins. The error type has the
size, alignment, tags and an opaque drop, but not the variants of the target's.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0. The dependencies are the vendored crates under `src/`, so
no registry access is needed. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-token-action/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-token-action && sha256sum -c MANIFEST.sha256)
```
