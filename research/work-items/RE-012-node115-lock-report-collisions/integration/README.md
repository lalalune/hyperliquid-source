# RE-012 #3911 · Rendered writer-delay collisions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Integration evidence](offline.log) records the sort selector at 0x476bf18,
whole-row replacement at 0x477c6b0 and the small-sort tests. The original
worker bases 6e55e0b1 and 9b506f8f landed as 57486d79c and ea0ddae19.
The Rust projection accepts drain order. Tie order above 20 inputs and
equivalence of the complete concurrent collector remain open.

## Blocked locked build

At e98c91056, Cargo refused to run the integrated lock tests with
`--locked --offline`. The transport lockfile omitted the existing clock
formatter and local zmij dependencies of node115-latency-ema-projection.
The isolated fixture cannot exercise the crate's actual feature gates.
One offline resolution populated those two entries and disambiguated
the existing registry copy of zmij. No manifest or registry version changed.

[Locked test results](cargo.log) include the failure and both reruns.
From the repository root, use Rust 1.95.0 and the cached locked crates.

```sh
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml --lib rw_lock
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml --lib --features profiled-lock rw_lock
```

The same lockfile refresh landed independently in `4a23c8594f`. Its
net-utils lock matches the tested file byte for byte. This change leaves
subsequent vendoring updates on main intact.
