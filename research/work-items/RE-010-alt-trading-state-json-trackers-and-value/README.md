# RE-010-alt-trading-state-json-trackers-and-value

Clean-room offline Rust 1.95.0 reconstruction of additional `#115` `serde_json` (`StrRead` / `SliceRead` / `IoRead<BufReader<File>>` / `serde_json::Value`) deserialization windows across the `#115` trading, oracle, HIP-3, tracker, orderbook, bridge, governance, and exchange state types.

## Target

- Artifact: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (Linux x86-64 ELF post-ThinLTO rebuild)
- Offline build: empty `CARGO_HOME`, `--offline --locked`, `0` `registry+` entries in `harness/Cargo.lock`, `tikv-jemallocator = "=0.6.0"`, `hashbrown = "=0.15.2"` (`allocator-api2`), `indexmap = "=2.7.1"`, `serde = "=1.0.229"`, `serde_json = "=1.0.154"`.

## Verified Summary

- Matched `#115` `.eh_frame` FDE windows in this packet: **198** (`census.json`)
- Registered from this packet: **173** (`research/byte-windows/alt-trading-state-json-w2.json`). The other **25** are registered by
  `RE-001-node115-foundation-smallmap-content-wave5` with identical compiled bodies, so `census.py --register` leaves them out.
- Total bytes: **155,181 B**
- Raw-equal bytes: **139,911 B** (90.16%)
- Extent mismatches: **0**
- Single-bit corruption controls: **198/198 PASS**
- Strictly excludes reserved struct readers (`SpotInfo`, `PerpAssetInfo`, `MarginTableSerde`, `PerpMeta`, `TokenInfo`, `SpotMeta`, `SpotClearinghouse`, `OutcomeSpec`, `SettledOutcomeSpec`, `MarginTierSerde`, `MarginTable`).

## Reproduction

```bash
CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps cargo build --release --offline --locked --manifest-path research/work-items/RE-010-alt-trading-state-json-trackers-and-value/harness/Cargo.toml --target-dir work/target-w2-b1
CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps cargo build --release --offline --locked --features second --manifest-path research/work-items/RE-010-alt-trading-state-json-trackers-and-value/harness/Cargo.toml --target-dir work/target-w2-b2
python3 research/work-items/RE-010-alt-trading-state-json-trackers-and-value/census.py --verify --rebuild work/target-w2-b1/release/deps,work/target-w2-b2/release/deps
python3 -m unittest tests/test_alt_trading_state_json_w2_115.py
```
