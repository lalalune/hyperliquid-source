# RE-010 cooldown, vote-round and minimum-leg bodies

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source shapes compile to the complete FDEs of three exchange
functions whose behavior was already recovered? Earlier source-level
comparisons of the last two had different extents and earned no credit.

| FDE | Bytes | Outside operands | Behavior recorded in |
| --- | ---: | ---: | --- |
| 0x2c59360..0x2c59471 | 273 | 253 / 253 | [HIP-3 count](../RE-010-node115-exchange-hip3-count/) |
| 0x2420b60..0x2420c88 | 296 | 236 / 236 | [global vote](../RE-010-node115-exchange-global-vote/) |
| 0x36939f0..0x3693bc1 | 465 | 453 / 453 | [minimum leg](../RE-010-node115-exchange-leg/) |

## Observations

* **Cooldown.** `checked_add_signed` with the fallback `NaiveDateTime::MAX`
  must be a function of another crate, inlined by ThinLTO. The same expression
  in the calling crate gives 252 bytes. The constant at 0x4679d0 is then
  defined in the helper crate's object. Chrono 0.4.38 is the vendored copy.
* **Vote round.** Each chain arm clones its own member set. Cloning after the
  selection gives 303 bytes or more. The set precedes two separate threshold
  words. An array of two is laid out before the set. The removal at
  0x28abef0 takes its caller location as an argument. With one caller LLVM
  removes that argument (289 bytes), so the probe has a second one, as #115 does at
  `impl_global.rs` line 974.
* **Minimum leg.** Both sides are read by index, as two-element arrays of
  32-byte reserve and 16-byte position records. The conversion is a separate
  function taking the token by value. Writing the whole check as one function
  with early returns gives 469 bytes. The `Option` result of the conversion is
  a choice: some forms returning a plain amount compile identically. This
  probe is one codegen unit without LTO.

Crate, type and function names are inferred. So is the crate split, beyond
the fact that this inlining order reproduces the bytes.

## Comparison

[verify.py](verify.py) builds twice and compares complete extents.
[bindings.json](bindings.json) lists every masked operand with its linked
address, source symbol or constant. All GOT slots are checked against
`.rela.dyn`. Every single-byte change of the three targets is rejected, as are
changed slot values and symbols. [rebuilt.hex](rebuilt.hex) holds the rebuilt
code in table order.

Not compared: the contents behind four vote-round data operands (the closure
vtable, two standard-library locations and the removal call location), since
the probe has its own source paths. The removal at 0x28abef0 and the rounding
at 0x4217e60 are opaque stand-ins in the probe. The static initializers are
also stand-ins. The layouts of unread words are unknown.

0x36a0fe0 was also tried. One source gives its 839-byte extent with two
registers exchanged, so it is not registered.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-three-bodies/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-three-bodies && sha256sum -c MANIFEST.sha256)
```
