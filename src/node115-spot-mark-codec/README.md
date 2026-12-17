# Node #115 Spot/Mark/ExternalPerp codec

This crate models the exact `Spot`, `Mark`, and `ExternalPerp` names, their
tagged visitor success words, unknown-variant `serde` error payloads, and
MessagePack fixstr encoding with two-step vector reserve/growth from
`research/work-items/RE-015-spot-mark-codec-115/` and
`research/work-items/RE-015-node115-constants-behavior-emulation/`. Evidence
is bound to Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The target serializer maps raw tag 0 to `Spot`, tag 1 to `Mark`, and every
other byte value to `ExternalPerp`, writing the fixstr marker and payload via
two-step `Vec::reserve` (`encode_fixstr_into`). `SpotMarkKind::visit_str_result`
matches node #115 `0x22e20d0`, returning `UnknownVariantError` formatted
identically to `serde::de::Error::unknown_variant` with the `.data.rel.ro`
variant table `0x642d150` (`["Spot", "Mark", "ExternalPerp"]`) for all rejected
inputs, verified against emulated `#115` machine-code vectors in
`tests/emulation_115.rs`.

Run from the repository root:

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
```
