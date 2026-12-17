# RE-007 Wave 1: node #115 first-party `risk` serde field visitors & `LogData` expecting

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Clean-room crate: `src/node115-risk-serde-visitors` (MIT, `#![forbid(unsafe_code)]`, pure `std`,
`0` `crates.io` registry entries).

## Result

**+6 previously unregistered first-party `risk` `.eh_frame` FDEs / `+4,699 B`** (`4,571 B` raw-equal,
`32` compiler-emitted ELF relocations, `4,571/4,571` non-relocation bytes equal, **`0` non-relocation
differences**, `18/18` negative corruption controls rejected, `2×` deterministic offline rebuild
under empty `CARGO_HOME`):

| Window ID | Target FDE | Size | Raw-equal | Relocs | Role |
|---|---|---:|---:|---:|---|
| `node115-risk-outcome-visitor-rmp-3bde060` | `0x3bde060..0x3bde2fa` | 666 B | 662 B | 1 | `OutcomeTracker` `FieldVisitor::visit_str` (RMP error niche) |
| `node115-risk-outcome-visitor-json-3bde300` | `0x3bde300..0x3bde59a` | 666 B | 662 B | 1 | `OutcomeTracker` `FieldVisitor::visit_str` (JSON error tag) |
| `node115-risk-spot-visitor-bytes-rmp-3bde5a0` | `0x3bde5a0..0x3bdedda` | 2,106 B | 2,102 B | 1 | `SpotClearinghouse` `FieldVisitor::visit_bytes` (RMP error niche) |
| `node115-risk-spot-visitor-str-json-3bdede0` | `0x3bdede0..0x3bdf04a` | 618 B | 562 B | 14 | `SpotClearinghouse` `FieldVisitor::visit_str` (JSON error tag) |
| `node115-risk-spot-visitor-str-rmp-3bdf050` | `0x3bdf050..0x3bdf2ba` | 618 B | 562 B | 14 | `SpotClearinghouse` `FieldVisitor::visit_str` (RMP error niche) |
| `node115-risk-logdata-expecting-5b09390` | `0x5b09390..0x5b093a9` | 25 B | 21 B | 1 | `LogData` `Expected::expecting` (`"struct LogData"`) |
| **Total** | **6 FDEs** | **4,699 B** | **4,571 B** | **32** | **0 non-relocation diffs** |

## Scope & Limits

- Pure static verification against node #115; no captured node execution.
- Stand-in error types (`RmpErr`, `JsonErr`) model only the return `Result` niche/tag ABI; full
  deserializer structs remain separate FDEs. No component gate is changed.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-serde-visitors-wave1/verify.py --rebuild
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-serde-visitors/Cargo.toml
python3 -m unittest tests.test_risk_serde_visitors_wave1_115 -v
```
