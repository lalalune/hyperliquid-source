# Node #115 Top-Level Exchange State Tracker Decoders (Wave 11A)

Reconstructs Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
MessagePack (`rmp-serde 1.3.0`, `serde 1.0.229`, `rustc 1.95.0`) decoders for top-level state trackers
and asset metadata records (`FundingTracker`, `PerpDex`, `FeeTracker`, `FeeSchedule`, `SpotInfo`,
`PerpMeta`, `TokenInfo`, `AgentTracker`, and their associated map/seq/deserializer monomorphizations).

## Offline Build (Zero Registry Dependencies)

All dependencies resolve strictly via `[patch.crates-io]` to vendored sources under `src/`
(`0` `crates.io` entries in `harness/Cargo.lock`):

```bash
CARGO_HOME=$(mktemp -d) RUSTFLAGS="-C symbol-mangling-version=v0 -C save-temps -C link-arg=-fuse-ld=lld" \
  cargo +1.95.0 build --release --offline --locked --manifest-path harness/Cargo.toml
```

## Summary

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 80 | 108,407 | 104,859 |
| exchange | 9 | 79,257 | 74,522 |
| foundation | 24 | 20,106 | 18,681 |
| fees | 7 | 17,759 | 16,768 |
| assets | 6 | 16,608 | 15,735 |
| rust-alloc | 28 | 8,816 | 8,228 |
| rust-core | 32 | 7,880 | 6,854 |
| **Total** | **186** | **258,833** | **245,647** |
