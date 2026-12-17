# `node115-base`

This crate integrates the Cargo-packaged foundation utilities for Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It forbids unsafe code in its own implementation. The calendar APIs use Chrono 0.4.38 and anyhow 1.0.86. The source of each published package and its licenses are preserved under `vendor/`.

The evidence packets document the [foundation map](../../research/work-items/RE-001-node115-base-foundation-map/README.md), [map entry calls](../../research/work-items/RE-001-node115-foundation-map-call-bindings/README.md), [UTC conversions](../../research/work-items/RE-001-node115-foundation-utc-time/README.md), [bucket timestamps](../../research/work-items/RE-001-node115-foundation-bucket-timestamp/README.md) and [calendar parsing](../../research/work-items/RE-001-node115-foundation-calendar-parse/README.md).
