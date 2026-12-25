# RE-011-node115-agy-evm-b1

Clean-room Rust (`#![forbid(unsafe_code)]`, `rustc 1.95.0 (59807616e 2026-04-14)`, ThinLTO, offline vendored deps) reconstruction and relocation-qualified byte-window verification for 4 Linux x86-64 node #115 `evm` functions (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Functions (1,190 B total, 0 non-relocation diffs)

| VA range | Size | Raw-eq | Relocs | Semantic role |
| --- | ---: | ---: | ---: | --- |
| `0x38d2790..0x38d2878` | 232 B | 207 B | 7 | `Book::local_mark_px`: collect BBO prices via `SideMap`, push `last_trade_px`, return `median_px(&pxs).unwrap_or(last)` |
| `0x5adf700..0x5adf8ac` | 428 B | 401 B | 9 | `revm-inspector` log hook (`z_vendor/revm-inspector/src/handler.rs:296:51`, `.data.rel.ro` `Location` `0x64bc5e8`): guard `result.wrapping_sub(1) < 0x37`, clone `ctx.logs.last().unwrap()` and drop |
| `0x3033dc0..0x3033ed1` | 273 B | 253 B | 5 | `core::ptr::drop_in_place::<Result<TxEip1559Wire, rmp_serde::decode::Error>>` (private callee of `0x30c2690`) |
| `0x3033ee0..0x3033fe1` | 257 B | 237 B | 5 | `core::ptr::drop_in_place::<Result<TxEip2930Wire, rmp_serde::decode::Error>>` (private callee of `0x30b3750`) |

## Verification

- `cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-node115-agy-evm-b1/harness/Cargo.toml`
- `python3 -B research/work-items/RE-011-node115-agy-evm-b1/verify.py --rebuild`
- `sha256sum -c research/work-items/RE-011-node115-agy-evm-b1/MANIFEST.sha256`
- `python3 -B -m unittest tests.test_agy_evm_b1_115 -v`

`verify.py` validates exact `.eh_frame` FDE extents, relocation-qualified byte equality (0 non-relocation diffs), 14 `.rodata`/`.data.rel.ro`/GOT/PLT operand bindings, the `.data.rel.ro` panic `Location` at `0x64bc5e8`, and 7 negative corruption controls.
