# RE-011 deposit filter over EVM logs, 0x42100c0: source match

Component `evm`, issue #3918. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to 0x42100c0..0x42106a0 (1,504 bytes)?

Result: the function `deposit` of [harness/src/main.rs](harness/src/main.rs). No byte differs outside relocation fields.
What the function does was known from [the interpreted run](../RE-011-i3918-evm-deposit-log-filter/README.md): a log of the
address 0x2222..22 with a `Received` event credits the native token, any other log is a credit when its contract is linked to
a token and its `Transfer` goes to the system address of that token.

## What the bytes say about the source

* Both events are read with `decode_log_validate` of alloy-sol-types 1.6.1. The refused `Transfer` is moved out and dropped,
  and the decoded one passes through an `Option`: the function keeps two copies of it and reads `to` from the second.
* The system address is built as a 20 byte array in both cases and then made an `Address`. With `return NATIVE` or with an
  `Address` in each arm its stack slot is shared with another value and the frame is 0x20 bytes smaller.
* In the native case the 32 byte hash is stored after the user (0x4210287 against 0x4210276). A struct literal with all fields stores it before
  the user, so the source here sets `hash` in a second step. In the token case the literal gives the right order.
* Four codegen units, with three argument decoders and a second user of the token map next to the function.

## Operands

[records.json](records.json) lists every field with the destination read from #115 and what the rebuild has there.
[bodies.bin](bodies.bin) has empty fields. [placed.bin](placed.bin) has these destinations in the fields and is the
registered body.

* Equal: the constants at 0x450f20 and 0x451390 and the ring search 0x4553270.
* 0x3897560 and 0x3897340 are the `Received` and `Transfer` decoders. The rebuild has 486 and 512 bytes, the node 510 and
  536. The names come from the event types and from earlier packets of these addresses.
* 0x4233010 is the drop of the decoder error, 213 bytes in both; one instruction differs (7 bytes from +0x76).
* 0x434f910 is the amount scaler of another crate. It is a stand-in with its signature; the real one is matched elsewhere.

## Limits

Names are descriptive. The meaning of the 32 bytes at the last argument is not claimed. rustc 1.95.0, opt-level 3, overflow
checks, thin LTO; ruint is the vendored 1.20.0. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-011-i3918-deposit-filter-match/check.py            # saved bodies
python3 -B research/work-items/RE-011-i3918-deposit-filter-match/check.py --rebuild  # builds again
```

A script takes the place of the linker and keeps the objects. Nothing is linked or run. The check also changes
every byte outside the fields in turn and requires that each change is found. Raw output: [offline.log](offline.log).
