# Rendering the two rejection messages from price retention

Partial HL115-052 / RE-007. Target Linux x86-64 release 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. [Open-interest gate](../RE-006-open-interest-gate-115/README.md) identifies the outer templates and mapped asset. [#3310](https://github.com/lalalune/hyperliquid-source/pull/3310) recovers the decision and projection. [#7079](https://github.com/lalalune/hyperliquid-source/pull/7079) produces two ordered typed messages, explicitly leaving their bytes open. [OracleKind formatting](../RE-007-node115-stream-e2-logic-byte-matches/README.md), [u32 formatting](../RE-012-generated-name-115/README.md), and [the f64 Display callback](../RE-015-node115-delegator-summary-json/README.md) are credited prior leaves.

## Both retained rows

0x366ce38 copies the source byte from the enclosing list descriptor +0x48. Independently, 0x366ce44, 0x366ced6 and 0x366cf66 select list indices 0, 1 and 2. The row closure holds the list index pointer at capture +8 and the source byte pointer at capture +0x18. These are distinct inputs.

0x447c72a..77b supplies three pointer/callback pairs to the template at 0x449121. The first mapped u32 uses 0x46f3b70, the list byte uses 0x3d66320, and the f64 uses 0x44e5c20. Both numeric adapters select the two-byte default placeholder descriptor at 0x43b857 and delegate to the credited decimal-u32 and f64 Display entries. In particular this amount uses ordinary Display, without an explicit precision or fixed suffix. The list labels in native code are `Spot`, `Mark`, `ExternalPerp`. As established by the earlier projection, a failed product formats as positive zero.

After appending that string's descriptor at 0x3d989e1..9f7 the row closure binds the second template at 0x43af28. Its first argument is the independent source byte, dispatched by 0x35c2d20: zero writes `oracle`, otherwise `reference`. Next are the same mapped u32 and the list byte, the latter appearing after the literal `oracle_kind=`. 0x3d98ac1..ad7 publishes this second descriptor. This ordering explains how a retained-list rejection can legitimately mention both “reference” and “Mark.” The source implements Display on the existing logical messages. Allocator capacity, diagnostic callback failure and downstream logging destinations remain outside the claim.

## Reproduce offline

From the repository root with Python 3.12, Capstone 5.0.7 and Rust 1.95:

```sh
python3.12 research/work-items/RE-007-node115-price-retention-messages/verify.py
python3.12 research/work-items/RE-007-node115-price-retention-messages/compare.py
cargo test --locked --offline --manifest-path src/node115-price-list-retain/Cargo.toml
```

The separate comparison recovers each template's three length-prefixed fragments and enum strings from the pinned ELF. It runs ordinary list retention and compares both emitted strings, punctuation, text order and absence of output for kept prices. Inputs include indices on either side of both mappings, the invalid-product zero branch and selected integral and fractional binary64 amounts. No captured program code was run.
