# RE-001 #3917: the EthEventId deserialize visitor, three copies

Component `bridge` worker packet for issue #3917. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One compiled body equals three complete #115 FDEs, 0x1802900, 0x2f86dd0 and 0x47d9c10, 945 bytes each and 2,835
bytes in all, outside 15 relocation operands per copy. It is the serde-derived `visit_seq` of

    pub struct EthEventId { b: u64, t: u64, e: EthEventKind, i: u64, h: primitive_types::H256 }

read through `rmp_serde::from_slice`. The field names and aliases are those of
`src/node115-alt-trading-action-deserialize`. Each copy reports `struct EthEventId with 5 elements`, calls its own
`invalid_length`, `EthEventKind` deserializer and rmp string reader, and checks the element count at
`serde_core/src/de/value.rs:1096:17`. All 45 operands are bound one by one in `records.json`: the two pointers
behind the `&str` and its `Expected` vtable are followed into the image, and the string, vtable layout and
`fmt` entry 0x5c4f180 must agree.

## What decided the shape

* The hash is `primitive_types::H256` with `impl-serde`: its deserializer is inlined and passes a 32-byte buffer to
  the string reader. A `[u8; 32]` newtype gives a 668-byte body that calls a separate deserializer.
* The inlining needs the codegen units of the `eth` crate left unmerged: 17 or more units give the #115 body for this
  small crate, 16 or fewer give the 668-byte one. The probe sets 32.

## Limits

* Names come from the repository reconstruction and the `Expected` string, not from symbols.
* The three `EthEventKind` deserializers, string readers and `invalid_length` copies are bound by address, not
  compared here.

## Check

`python3 verify.py` compares the committed compiler output with #115. `--build` compiles twice first with rustc
1.95.0, opt-level 3, overflow checks and thin LTO, offline and locked. Output with the rejected corruptions:
`offline.log`.
