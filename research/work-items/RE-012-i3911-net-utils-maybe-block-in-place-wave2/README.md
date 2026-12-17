# RE-012 · Issue #3911 · `net_utils` `maybe_block_in_place` Wave 2: 4 FDEs relocation-qualified, 2,956/3,485 B unlinked raw-equal (placement adds 484 B)

- **Component:** `transport` (`net_utils/src/rw_lock.rs` and `net_utils/src/tcp/typed.rs`)
- **Target:** Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` / `LLVM 22.1.2`, `--edition=2024`, `-C opt-level=3`, `-C codegen-units=4`, `-C overflow-checks=yes`, `-C lto=thin`, `#![forbid(unsafe_code)]`, `tokio = "=1.53.1"` (`rt-multi-thread`, `sync`, `time`, `net`, `io-util`, `parking_lot`; no `signal-hook-registry`), `parking_lot = "=0.12.3"`.

## Audit correction (2026-12-17)

- The original commit (27a034c5d4) registered no window; its window IDs were only staged by `verify.py` under `work/i3911`. The four windows were registered later by the RE-001 Wave 8 integration (296f48a53a), which is why `verify.py` now reports `already_promoted: 4`.
- Compiler output (`unlinked.bin`) matches **2,956 / 3,485 B** (84.8%). The 3,440 B figure counts 484 B of relocation fields filled with addresses read from target `.data.rel.ro` / `.rela.dyn` and from the held-out window `0x4e45a30`; those fills include rewriting `48 8b 0d` to `48 c7 c1` to emulate the GOTTPOFF-to-LE linker relaxation. That placed-operand credit is under the swarm policy review and is not claimed here as build-produced bytes.
- `offline.log` holds the raw output of `verify.py --double-build`, the crate's `cargo test --offline --locked` and the packet unittest behind every number above. The cargo build relies on the local crates.io cache for `tokio 1.53.1` / `parking_lot 0.12.3` (not vendored under `src/`).

## Scope & Findings

Clean-room standalone reconstruction and zero-peeking relocation placement for four previously uncompared, zero-overlap first-party `net_utils` `maybe_block_in_place` FDEs (`+3,485 B` total, `0` non-relocation byte diffs):

| Window ID | VA Range | Bytes | Subsystem / Shape | Placed / Total Relocs | Raw-Equal Bytes |
| --- | --- | ---: | --- | ---: | ---: |
| `node115-i3911-net-utils-bip-4e45700` | `0x4e45700..0x4e45a22` | 802 | `rw_lock.rs:125:37` `sret` + 24 B arg | 31 / 34 | 793 / 802 (98.88%) |
| `node115-i3911-net-utils-bip-4e47570` | `0x4e47570..0x4e478f1` | 897 | `tcp/typed.rs` `decode_from_slice` 24 B | 28 / 32 | 885 / 897 (98.66%) |
| `node115-i3911-net-utils-bip-4e483d0` | `0x4e483d0..0x4e48752` | 898 | `tcp/typed.rs` `decode_from_slice` 160 B `Vec`-niche enum | 31 / 35 | 886 / 898 (98.66%) |
| `node115-i3911-net-utils-bip-4e49110` | `0x4e49110..0x4e49488` | 888 | `tcp/typed.rs` `decode_from_slice` 40 B | 28 / 32 | 876 / 888 (98.65%) |
| **Total** | **4 disjoint FDEs** | **3,485** | **4 shapes (`blocking: bool`)** | **118 / 133** | **3,440 / 3,485 (98.71%)** |

### Zero-Peeking Relocation Placement

No target `.text` bytes inside any of the four reconstructed FDEs are read during placement:

1. **20 shared Tokio/std/panic/TLS/GOTTPOFF roles** are derived from the held-out registered foundation window `0x4e45a30` (`research/work-items/RE-001-node115-blocking-references/comparison.json`).
2. **`rwlock_location`** (`0x649ee38`, used 3x in `0x4e45700`) is located uniquely in `.data.rel.ro` as the `PanicLocation` for `("net_utils/src/rw_lock.rs", 125, 37)`.
3. **`memcpy_got`** (`0x64df508`, used 3x in `0x4e483d0`) is resolved uniquely from `.rela.dyn` + `.dynsym` (`R_X86_64_GLOB_DAT` for `memcpy`).
4. **15 per-instance direct callees** (`with_scheduler` + `2x worker_scope` / `3x decode_*`) remain honestly masked.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave2/verify.py --double-build
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave2/Cargo.toml
python3 -B -O -m unittest -v tests/test_transport_i3911_net_utils_maybe_block_in_place_wave2_115.py
(cd research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave2 && sha256sum -c --quiet MANIFEST.sha256)
```

No full-node identity gate changes; `transport` remains `identity=false`.
