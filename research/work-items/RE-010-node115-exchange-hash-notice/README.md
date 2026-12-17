# RE-010 hash notice for the current height

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x5a6c8f0..0x5a6cbbb? Its
behavior was recorded by the
[height hash notification](../RE-001-node115-height-hash-notification/)
packet. The only direct caller is 0x5444319.

Result: 715 of 715 bytes in extent, 695 of 695 outside operands.

## Observations

Tests in order. The state is the pointer at +0x450 of the first argument.

| Test | Result |
| --- | --- |
| freeze height set and below the height | panic, `exchange.rs` 607:17 |
| freeze height equal to the height | no message |
| height not a multiple of the interval at state +0x39c8 | no message |
| tag at +0 is 2 | no message |
| map at +0x400 empty, or its last key is not the height | no message |
| otherwise | the height and the 32-byte value of the last row are sent |

* The panic text and location are those of the
  [10,000-height gate](../RE-010-node115-exchange-snapshot-gate/) at 0x5a6db30.
  The send is the same counted Tokio 1.53.1 send. Here the freeze test comes
  before the divisibility test. There it comes after.
* The division has no test for a zero interval.

## Inferences

* The interval is a `NonZeroU64`. Otherwise Rust adds a panic for zero.
* The tag at +0 is 64 bits wide and has few values: it is loaded whole and
  compared as 32 bits. An `Option` of a two-value enum gives the same bytes as
  the plain three-value enum in the probe.
* The map is the tree or ring map of the other exchange packets. Ring rows
  take 0x28 bytes.
* Copying the row before the key test sets the order in which the message is
  written. Reading the hash only when the message is built changes two
  instructions.
* Type, field and function names are inferred, except `freeze_height`, `locus`
  and `context.height()`. Atomic orderings are not visible in x86 code. That
  the 32 bytes are a hash is taken from the earlier packet.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected. The assertion text
and its location are read from the target. [bindings.json](bindings.json)
lists the operands.

No credit is claimed for callees. As in the 10,000-height gate, the probe has a
bounded sender as a second user of the list push, which keeps that push a call.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and cached locked dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-hash-notice/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-hash-notice && sha256sum -c MANIFEST.sha256)
```
