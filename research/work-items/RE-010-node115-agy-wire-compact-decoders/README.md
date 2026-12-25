# RE-010 · Node #115 `action-wire` compact wire decoders (`0x3be5340`, `0x3c262a0`)

- Component ID: `action-wire` (first-party)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Scope: Two complete first-party `.eh_frame` FDEs (2,335 B total), 0 non-relocation byte
  differences outside 28 bound ELF relocations, 0 overlaps, 0 crates.io `registry+` entries.
  No progress gate is requested by this packet.

## Matched functions

| Function | #115 FDE (end excl.) | Size | Raw-equal | Fixed-equal | Relocs | Notes |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `decode_order` | `0x3be5340..0x3be572c` | 1,004 B | 954/1,004 | 948/948 | 14 | Compact binary `Order` decoder (`split_first_chunk` + `split_first`, 4-entry length switch at `0x7b365c` + 9-entry order-type switch at `0x7b366c`, calls `0x3ced3b0`/`0x3be5730` cold `Error::V134` helpers from `RE-001-i3917`) |
| `decode_multi_sig` | `0x3c262a0..0x3c267d3` | 1,331 B | 1,276/1,331 | 1,275/1,275 | 14 | Compact wire `MultiSigAction` decoder (`rmp_serde::Deserializer::from_read_ref` with `set_max_depth(32)` -> `MultiSigWire` `0x31fe860`, calls `decode_action(&payload_bytes, false)` `0x38d96c0` from `RE-009-i3923`, boxes `Action` into `MultiSigPayload`) |

## Observations vs inferences

- Observed: exact FDE boundaries in `.eh_frame_hdr`/`.eh_frame`, exact instruction bytes
  outside 28 ELF relocations, exact 4-entry (`0x7b365c`) and 9-entry (`0x7b366c`) jump tables,
  and exact `Error` tags (`0x69`, `0x6a`, `0x86`, `0x87`, `0x88`, `0xc0`, `Ok` niche `0x1a2`).
- Inferred: Rust type/field names (`Order`, `Trigger`, `Tif`, `Tpsl`, `MultiSigWire`,
  `MultiSigPayload`, `MultiSigAction`); `E`/`Error` and `Action` variants outside the exercised
  tags are size/alignment stand-ins matching `#115` layouts.

## Reproduction and checks

Built offline with `rustc +1.95.0` (edition 2021, `opt-level = 3`, `overflow-checks = true`,
`codegen-units = 16`, `lto = "thin"`, `#![forbid(unsafe_code)]` on `dec_order`/`dec_msig`/`app`,
repo-vendored `rmp-serde 1.3.0` from `src/node-runtime/vendor/`, empty `CARGO_HOME`):

```sh
CARGO_HOME=/tmp/empty-cargo-home cargo +1.95.0 test --offline --locked \
  --manifest-path research/work-items/RE-010-node115-agy-wire-compact-decoders/probe/Cargo.toml \
  -p dec_order -p dec_msig
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-010-node115-agy-wire-compact-decoders/verify.py --rebuild --check
python3 -B -m unittest tests.test_agy_wire_compact_decoders_115 -v
python3 -B tools/byte_window_overlaps.py
```
