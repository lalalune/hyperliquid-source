# node115-risk-margin-table-serde

Independent clean-room Rust reconstruction of node #115 `risk` (`#3916`, `RE-007`)
`MarginTierSerde` and `MarginTable` MessagePack (`rmp-serde`) and JSON (`serde_json`)
serialization/deserialization routines, targeting Linux x86-64 `artifacts/node/115/hl-node`
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

- All reconstructed `risk` types and conversion/serde logic live in `src/lib.rs` under `#![forbid(unsafe_code)]`.
- `src/jem_shim.rs` provides a minimal zero-dependency jemalloc-ABI `GlobalAlloc` adapter matching `tikv-jemallocator` 0.6.0 call lowering on Linux x86-64 so post-ThinLTO `.rcgu.o` objects build deterministically offline with zero `crates.io` registry dependencies and zero C toolchain dependencies.
- Evidence packet: `research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/`.
