# RE-010 digest publication every 10,000 heights

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x5a6db30..0x5a6dd2f, and what
does it decide? Earlier work placed it as the
[post-block gate](../RE-017-abci-post-root-115/) called at 0x59ec817 and
described its [divisibility test](../RE-001-node115-exchange-divisibility-handoff/).

Result: 511 of 511 bytes in extent, 475 of 475 outside operands.

## Observations

| State | Result | Message |
| --- | --- | --- |
| height not a multiple of 10,000 | none, input freed | no |
| no input | none | no |
| publisher tag at +0 is 1 | input | no |
| state tag at +0x10e8 is 1, freeze height below height | panic | no |
| same tag, freeze height equal to height | input | no |
| otherwise | input | yes |

* The panic text is `freeze_height >= self.locus.context.height()`, at
  `l1/src/exchange/exchange.rs` 607:17. The height is at +0x28 of the state,
  the freeze height at +0x10f0.
* The message is the 40 bytes at +0x38 of the input: a word, then 32 bytes.
* A shared counter is raised before the send and lowered if the channel is
  closed. The send is Tokio 1.53.1 `UnboundedSender::send`, with only the list
  push at 0x581a4f0 left as a call.

## Inferences

* The freeze field is an `Option<u64>`, `scheduled_freeze_height` in the
  [state encoder layout](../RE-009-state-encoder-layout-115/). The probe does not use
  that type. In this build `Option<u64>` and `bool` tags are tested as a byte
  against zero, where the target compares with 1. The code is equally long. The
  probe declares three-value enums to get the comparison with 1. They are
  stand-ins, not evidence for a third state. The cause of the difference is
  open. The type of the publisher tag is unknown.
* The height is tested before the input. The reverse order gives 505 bytes.
* Type, field and function names are inferred, except `freeze_height`,
  `locus` and `context.height()`. Atomic orderings are not visible in x86 code.
  That the word at +0x38 is a height, and the 32 bytes a digest, is inferred.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected. The assertion text
and its location are read from the target. [bindings.json](bindings.json)
lists the operands.

No credit is claimed for callees. The probe's list push is built with overflow
checks and differs from 0x581a4f0, which another packet matches. The probe has
a bounded sender as a second user of that push. Without one the push is
inlined (1,006 bytes).

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-snapshot-gate/verify.py
python3 -B -m unittest tests.test_exchange_three_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-snapshot-gate && sha256sum -c MANIFEST.sha256)
```
