# RE-002: reconstruct a node #115 date-only string visitor

Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [existing build comparison](../RE-002-node115-rust-vendor-wave7-census/census.json)
identifies the verified native window `0x44ebbb0..0x44ebd04` as Chrono 0.4.38
`NaiveDateVisitor::visit_str` (320/340 matched bytes). Its two LEAs select
`0x6405480..0x6405540`: eight 24-byte records for numeric year,
space, literal hyphen, numeric month, space, literal hyphen, numeric day,
and trailing space. The two literal pointers resolve through ELF relative
relocations to the one-byte `-` token. The direct call at `0x44ebc8f`
goes to format parser `0x1620be0`. The visitor checks both the nonnull
remainder pointer and zero remaining byte length before calling
`0x1627430` through slot `0x64e1b48`; it stores the upper half of
the successful constructor result at output `+4`.

The reconstructed Rust entry point accepts just the visitor's complete
date string. Numeric fields trim leading whitespace. The literals accept
whitespace only at their surrounding item boundaries. Field-level parse
errors precede a trailing-content error, which precedes final calendar
validation. The packed word uses the existing independently reconstructed
CE-day conversion; no replacement calendar representation, datetime
fraction policy or checkpoint changes are involved. This does not implement
Serde ABIs, JSON/MessagePack visitor selection, arbitrary format lists,
or any particular state importer.

## Validate offline

Run from repository root with Capstone 5.0.7 and a local Cargo cache containing
the checksum-locked published reference crates.

```sh
python3 -B research/work-items/RE-002-node115-iso-calendar-date/verify.py
python3 -B research/work-items/RE-002-node115-iso-calendar-date/compare.py
cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

The static check authenticates code, records and relocation slots against
the target digest. The differential probe runs only the independently
compiled reference source and candidate Rust, compares calendar year and
ordinal or exact parse error, and includes Unicode whitespace, truncations,
wrong separators, remainder precedence and invalid calendar dates.
Neither check executes the captured ELF.
