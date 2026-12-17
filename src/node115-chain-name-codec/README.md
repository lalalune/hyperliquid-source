# Node #115 chain-name codec

This crate independently models the four observed chain-name tags and exact
wire spellings, their visitor success words, unknown-variant `serde` error
payloads, and MessagePack fixstr encoding with two-step vector reserve/growth.
Evidence is in `research/work-items/RE-015-chain-codec-115/`,
`research/work-items/RE-015-node115-chain-decode-emulation/`, and
`research/work-items/RE-015-node115-constants-behavior-emulation/`, bound to
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The target packets establish `0=Local`, `1=Sandbox`, `2=Testnet`, and
`3=Mainnet`. The serializer writes `0xa5` plus `Local`, or `0xa7` plus one of
the three seven-byte names via two-step `Vec::reserve` (`encode_fixstr_into`
and `FixstrGrowth`). `ChainName::visit_str_result` matches node #115
`0x14be010`, returning `UnknownVariantError` formatted identically to
`serde::de::Error::unknown_variant` with the `.data.rel.ro` variant table
`0x63f8748` (`["Local", "Sandbox", "Testnet", "Mainnet"]`) for all rejected
inputs, verified against emulated `#115` machine-code vectors in
`tests/emulation_115.rs`.

Run from the repository root:

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/node115-chain-name-codec/Cargo.toml
```
