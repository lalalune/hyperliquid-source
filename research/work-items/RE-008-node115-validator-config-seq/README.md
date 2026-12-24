# RE-008: the ValidatorConfig sequence visitor 0x1835d70

Component `consensus` lead packet for issue #3926. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One compiled body equals the complete #115 FDE 0x1835d70 (658 bytes) outside 7 relocation operands: 630 bytes are
equal, the other 28 are the operand fields, each bound to its destination in `records.json`. It is the serde-derived
`visit_seq` of

    pub struct ValidatorConfig { key: primitive_types::H256, #[serde(default)] sentry_ips: SentryIps }

with `SentryIps` read through `try_from = "Vec<Ipv4Addr>"`, instantiated for
`SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`. Its only caller is the registered
`any_inner::<ValidatorConfig::__Visitor>` 0x1a4cce0.

Bound operands: the `Expected` string `struct ValidatorConfig with 2 elements` and its vtable (fmt 0x5c4f180),
`invalid_length` 0x17fbb40, the serde default `Visitor::visit_u8` 0x2650dc0 (the impl-serde hex visitor fed one
byte), `next_element_seed::<SentryIps>` 0x233d5b0 (registered by RE-002-i11389-sentry-ips-seq-element-p08), the
location `serde_core src/de/value.rs:1096:17` and the `panic_const_add_overflow` GOT slot (0x1681da0).

## What decided the shape

* The key is `primitive_types::H256` with `impl-serde` (primitive-types 0.12.2), as RE-001-i3917-bridge-eth-event-id-visitor
  found for `EthEventId`. The `[u8; 32]` newtype `Hash32` of RE-008-alt-state-type-decoders gives a 339-byte body that
  calls a separate `Hash32::deserialize::<U8Deserializer>`; that packet lists 0x1835d70 as "inlines the hex decoding".
* The probe crate is built with 32 codegen units, as in the bridge packet. Other unit counts were not tried here.

## Limits

* Names come from the `Expected` string and the repository reconstruction, not from symbols.
* The second-band sibling 0x480e170 (686 bytes; it calls the `SentryIps` U8 deserializer 0x595a500 itself) is not
  matched: 566 of the first 658 bytes differ (`sibling.py`). It stays unregistered.
* The callees are bound by address, not compared here.

## Check

`python3 verify.py` compares the committed compiler output with #115, flips every byte and drops every operand (all
rejected). `--build` compiles twice first with rustc 1.95.0, opt-level 3, overflow checks and thin LTO, offline and
locked. `python3 sibling.py` prints the negative result. Output: `offline.log`.
