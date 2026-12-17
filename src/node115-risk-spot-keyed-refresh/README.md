node115-risk-spot-keyed-refresh
===============================

Independently authored Rust (MIT) that rebuilds node #115 `0x3bfa110`
(`SpotClearinghouse` keyed refresh, 350 B) relocation-qualified. Evidence and
reproduction: `research/work-items/RE-007-node115-risk-spot-keyed-refresh`.

Build: `RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked`.
Placeholder call boundaries are marked in `main.rs`; they are not
reconstructions.
