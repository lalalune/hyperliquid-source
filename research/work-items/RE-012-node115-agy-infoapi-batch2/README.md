# RE-012 · Node #115 `info-api` Batch 2 (3 complete FDEs, 3,826 B)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and clean-room Rust 1.95.0 reconstruction only; no captured node code runs.

## Matched functions

| Address | Size | Raw-equal | Relocs | LSDA | Component | Role |
|---|---:|---:|---:|---:|---|---|
| `0x2a436e0..0x2a43d66` | 1,670 B | 1,494 B | 44 | 60 B (exact) | `info-api` | Profiled read closure on `Lock<State6f0>` returning `Option<Val48>` |
| `0x2a3af70..0x2a3b69e` | 1,838 B | 1,619 B | 55 | 144 B (exact) | `info-api` | `spotClearinghouseState` profiled read closure returning `ReplyA8` |
| `0x237b7f0..0x237b92e` | 318 B | 295 B | 6 | 36 B (exact) | `info-api` (`rust-alloc`) | `alloc::vec::SpecFromIterNested::from_iter` mapping `&[Dex510]` with `&chain.f90` |

All 3 functions have 0 non-relocation byte differences, exact `.eh_frame` CFI unwind programs,
byte-identical `.gcc_except_table` LSDAs, exact `.rodata` constant matches, and uniquely bound
relocation targets.

## Model notes & assumptions

- Profiled-lock measurement order is `(r, wait, held)` (`measure` returns `(R, f64, f64)`), verified
  directly by the 0xA8-byte `ReplyA8` stack layout in `0x2a3af70` (`value` at `+0x00`, `blocked`
  at `+0xA8`, `wait` at `+0xB8`, `held` at `+0xC0`).
- Callee bodies, sampler/recorder statics, and opaque field spans are layout-equivalent placeholders.
- `0x237b7f0` is `alloc` `SpecFromIterNested::from_iter` (rustc 1.95.0 sysroot) instantiated for
  `info-api` and credited with `"dependency": "rust-alloc"`.
- Zero `crates.io` dependencies: `harness/Cargo.toml` and `harness/Cargo.lock` use only vendored
  workspace crates (`parking_lot 0.12.3`, `tikv-jemallocator 0.6.0`).

## Reproduce

```sh
p=research/work-items/RE-012-node115-agy-infoapi-batch2
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" --target-dir work/agy-infoapi-b2-test
python3 -B "$p/verify.py" --rebuild --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_infoapi_batch2_115 -v
```
