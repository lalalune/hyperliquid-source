# RE-012: Node #115 `GossipArtifacts::snapshot` profiled read rebuild (`0x2a51460`, `0x4fc08b0`)

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component**: `node-runtime` (static clean-room Rust reconstruction; `hl-node` is never executed).
- **Toolchain**: `rustc 1.95.0` (`--release --offline --locked`, `-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true`), 100% repo-vendored crates (`0` `crates.io` entries in `harness/Cargo.lock`), `#![forbid(unsafe_code)]`.

## Matched `.eh_frame` FDEs (`+4,428 B`, 0 non-relocation byte diffs)

| #115 VA | End VA | Bytes | Raw Equal | Fixed Equal | Reloc Fields | LSDA | Role |
|---|---|---:|---:|---:|---:|---:|---|
| `0x2a51460` | `0x2a51d06` | 2,214 | 2,003 | 2,002 / 2,002 | 53 | 104 B (equal) | `GossipArtifacts::snapshot` profiled read (`ProfiledRwLock::compute_read` cloning `GossipPolicy`, CGU 1) |
| `0x4fc08b0` | `0x4fc1156` | 2,214 | 2,015 | 2,002 / 2,002 | 53 | 104 B (equal) | `GossipArtifacts::snapshot` profiled read (`ProfiledRwLock::compute_read` cloning `GossipPolicy`, CGU 2) |

Each FDE matches the rebuilt `STT_FUNC` section byte-for-byte outside its 53 ELF relocation fields, with equal `.eh_frame` CFI program, equal augmentation (`zPLR`), equal 104-byte LSDA, 1-to-1 symbol-to-target bindings, and matching `.rodata` constants (`1.0e9`, `1.0`, `0.0`, `0.1`, `1000.0`).

## Reproducing & Verifying

```bash
cargo test --offline --locked --manifest-path research/work-items/RE-012-node115-agy-runtime-batch2/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-agy-runtime-batch2/verify.py --rebuild
python3 -B research/work-items/RE-012-node115-agy-runtime-batch2/verify.py --controls
(cd research/work-items/RE-012-node115-agy-runtime-batch2 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_runtime_batch2_115 -v
```
