# node115-risk-median

Independently authored Rust (MIT) for RE-007 packet
[RE-007-i3916-risk-median-rebuild](../../research/work-items/RE-007-i3916-risk-median-rebuild/README.md).
The `median` library crate holds the median of node #115 0x452aec0 (sorted copy, stable sort,
empty check after sorting, floor midpoint of the middle pair). It must be a library crate: from
the binary crate rustc calls the sort instance directly, while #115 calls it through a GOT slot.
`main` only links it. `cargo +1.95.0 test --offline --locked -p median` runs the behaviour tests.
