# RE-010 vote against a group with cleared words

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x2420c90..0x2420e59? The
[global vote](../RE-010-node115-exchange-global-vote/) study recovered its
role: actions 30, 51, 104 and 93 vote with both group words cleared.

Result: 457 of 457 bytes in extent, 381 of 381 outside operands.

## Observations

* The second argument is a 312-byte record written at 0x2bf036d..0x2bf03cb:
  the 240-byte action, a reference at +0xf0, a reference to exchange +0x3d40
  at +0xf8, and the voter at +0x100. The voter is a tag and 32 bytes, then a
  tag and 20 bytes, as 0x28b02b0 reads it.
* Each chain arm clones its own set before the action is copied out. The
  zeroed words follow the set. 0x2699750 borrows that group, which is dropped
  on return.
* The exception table sends both cleanup calls, 0x24726c0 and 0x24385a0, to
  the terminate pad at 0x2420e53. So the drop of the action can unwind. A
  probe whose action drop cannot unwind has 463 bytes.

## Inferences

* The action reaches 0x2699750 through an inlined function taking it first.
  Calling directly reads the +0xf8 word before the copy (470 bytes in a draft), and
  binding the action first moves a stack slot (446 bytes in a draft).
* The record looks like a closure environment. Closures passed to a generic
  helper did not reproduce the bytes: seven forms gave 455 to 512. The source
  may still use one. The probe uses a plain struct.
* Type, field and function names are inferred. The type behind +0xf0 is
  unknown.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. `memcpy` is checked by its imported name. The other GOT slots are
checked against `.rela.dyn`. Every single-byte change of the target is
rejected. [bindings.json](bindings.json) lists the operands.

Not compared: the contents behind five standard-library data operands. 0x2699750
and the drop of the action are opaque stand-ins. So are the static
initializers.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-cleared-group/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-cleared-group && sha256sum -c MANIFEST.sha256)
```
