# RE-012: Node #115 `node::channel::delayed` builders rebuild (`0x2e06ac0`, `0x2e06e40`)

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component**: `node-runtime` (static clean-room Rust reconstruction; `hl-node` is never executed).
- **Toolchain**: `rustc 1.95.0` (`--release --offline --locked`, `RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0"`), 100% repo-vendored crates (`0` `crates.io` entries in `probe/Cargo.lock`).

## Matched `.eh_frame` FDEs (`+1,764 B`, 0 non-relocation byte diffs)

| #115 VA | End VA | Bytes | Raw Equal | Fixed Equal | Reloc Fields | LSDA | Role |
|---|---|---:|---:|---:|---:|---:|---|
| `0x2e06ac0` | `0x2e06e32` | 882 | 802 | 802 / 802 | 20 | 64 B (equal) | `node::channel::delayed::<Arc<X>>` (1-pointer delayed channel builder) |
| `0x2e06e40` | `0x2e071b2` | 882 | 802 | 802 / 802 | 20 | 64 B (equal) | `node::channel::delayed::<Pair>` (2-pointer enum delayed channel builder) |

Each FDE matches the rebuilt `STT_FUNC` section byte-for-byte outside its 20 ELF relocation fields, with equal `.eh_frame` CFI program, equal augmentation (`zPLR`), equal 64-byte LSDA, 1-to-1 symbol-to-target bindings, and matching `.rodata` format template (`0x434b16`).

## Reproducing & Verifying

```bash
cargo test --offline --locked --manifest-path research/work-items/RE-012-node115-agy-runtime-batch3/probe/Cargo.toml --bin hl
python3 -B research/work-items/RE-012-node115-agy-runtime-batch3/verify.py --rebuild
python3 -B research/work-items/RE-012-node115-agy-runtime-batch3/verify.py --controls
(cd research/work-items/RE-012-node115-agy-runtime-batch3 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_runtime_batch3_115 -v
```
