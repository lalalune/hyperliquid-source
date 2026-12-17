# RE-005-i3907-serialization-drops-and-decoders-wave2

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `tikv-jemallocator = "=0.6.0"` offline `--locked`) reconstruction of **4 brand-new, strictly disjoint first-party `serialization` FDEs (`+1,461 B`)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Reconstructed FDEs (`+1,461 B`, `0` non-relocation diffs, `23/24` zero-peeking relocs placed -> `1,458 / 1,461 B = 99.79%` raw-equal, `3/4` 100.00% raw-equal = `1,032 B`)

| VA | Size | Relocs Placed | Raw-Equal | Symbol / Semantics |
|---|---:|---:|---:|---|
| `0x2aa0ec0` | `256 B` | `5 / 5` | **`256 / 256 B` (100.00%)** | `drop_in_place::<Struct2aa>` (`Vec<Elem40>` with `Arc` at `+0x20`) |
| `0x4e05c10` | `456 B` | `9 / 9` | **`456 / 456 B` (100.00%)** | `<Box<[Struct2064; 3]> as bincode_fork::Decode>::decode` |
| `0x5968840` | `320 B` | `4 / 4` | **`320 / 320 B` (100.00%)** | `<Struct2064 as bincode_fork::Decode>::decode` |
| `0x5b57470` | `429 B` | `5 / 6` | `426 / 429 B` (99.30%) | `<Vec<BlockAndArcs400> as bincode_fork::Encode>::encode::<SizeWriter>` |

## Zero-Peeking & Verification

- `place_zero_peeking()` resolves `23 / 24` relocations exclusively from pure `#115` ELF `.plt`/`.rela.dyn` (`memcpy@GOT`, `_Unwind_Resume@plt`), already-registered disjoint windows (`node115-fp-w6-serialization-5821340`, `node115-fp-w6-serialization-58214b0`, `node115-fp-w6-serialization-5822b90`, `node115-fp-w9-consensus-58292c0`, `node115-w2-thinlto-5a8e7c0`, `node115-native-w3-tls-0315`, `node115-native-w3-tls-0320`, `node115-std-1680cab`, `node115-std-1681da0`, `node115-reserve-failure-141e251`), and the packet's own sibling `0x5968840`. The single remaining `.data.rel.ro` `PanicLocation` in `0x5b57470` is left masked.
- `cargo +1.95.0 test --offline --locked` runs 4 clean-room behavioral unit tests covering drop refcounts, `Ok`/`Err` decode paths, and exact `SizeWriter` byte counts.
- `rebuild.py --double-build` verifies deterministic bit-exact compilation across two independent temporary target directories plus 6 negative-control suites (`4` trunc, `4x6 = 24` shifts, `4` 1-bit flips, `4` VA+1 displacement checks, `4` reloc-mask controls, `4` reversibility checks).

## Commands

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-005-i3907-serialization-drops-and-decoders-wave2/Cargo.toml --offline --locked
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-005-i3907-serialization-drops-and-decoders-wave2/rebuild.py --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_serialization_i3907_drops_and_decoders_wave2_115.py
```
