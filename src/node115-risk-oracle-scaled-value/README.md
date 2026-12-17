# Node #115 oracle scaled value

Independently authored Rust for one clearinghouse oracle helper of Linux
x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

`scaled_value` (`0x4485840..0x448599f`) reads the row for `asset % 10000`,
reads the asset's signed 64-bit value from a per-asset map (0 if absent) and
returns their checked signed product, or `None` when the row factor is
negative or the product overflows. Units and field names are not established.

Comparison, build recipe and limits:
[`research/work-items/RE-007-node115-risk-oracle-scaled-value`](../../research/work-items/RE-007-node115-risk-oracle-scaled-value/README.md).
