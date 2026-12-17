# RE-012 · Issue #3911 · TCP Write Bincode Encode Peers (`3x901 B + 383 B = +3,086 B`)

- **Component:** `transport` (`net_utils/src/tcp/write.rs`)
- **Target:** Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` / `LLVM 22.1.2`, `--edition=2024`, `-C opt-level=3`, `-C overflow-checks=yes`, `-C lto=thin`, `#![forbid(unsafe_code)]`, `tokio = "=1.53.1"` (`rt-multi-thread`, `sync`, `time`, `net`, `io-util`, `parking_lot`; no `signal-hook-registry`), `tikv-jemallocator = "=0.6.0"`.

## Scope & Findings

Clean-room standalone reconstruction and zero-peeking relocation placement for four previously uncompared, zero-overlap first-party `net_utils/src/tcp/write.rs` bincode write-encode wrappers (`+3,086 B` total, `0` non-relocation byte diffs):

| Window ID | VA Range | Bytes | Shape | Placed / Total Relocs | Raw-Equal Bytes | `.rodata` Jump Table |
| --- | --- | ---: | --- | ---: | ---: | --- |
| `node115-i3911-tcp-write-encode-2701050` | `0x2701050..0x27013d5` | 901 | shared (`encode_901`) | 44 / 47 | 889 / 901 (98.67%) | `0x5f3b88` |
| `node115-i3911-tcp-write-encode-27013e0` | `0x27013e0..0x2701765` | 901 | shared (`encode_901`) | 44 / 47 | 889 / 901 (98.67%) | `0x5f3ba8` |
| `node115-i3911-tcp-write-encode-2701770` | `0x2701770..0x2701af5` | 901 | shared (`encode_901`) | 44 / 47 | 889 / 901 (98.67%) | `0x5f3bc8` |
| `node115-i3911-tcp-write-encode-58610b0` | `0x58610b0..0x586122f` | 383 | outlined (`encode_383`) | 17 / 18 | 379 / 383 (98.96%) | `0x935d00` |
| **Total** | **4 disjoint FDEs** | **3,086** | **2 shapes** | **149 / 159** | **3,046 / 3,086 (98.70%)** | **4 unique** |

### Zero-Peeking Relocation Placement

No target `.text` bytes inside any of the four reconstructed FDEs are read during placement:

1. **43 shared operands per 901 B FDE** (`Timespec::now`, `Timespec::sub_timespec`, `ARGUMENTS`, Tokio TLS `CONTEXT` GOTTPOFF IE->LE relaxation, `panic_access_error`, `panic_fmt`, `Display::fmt`, `_rjem_sdallocx`, `drop_in_place::<std::io::Error>`, `drop_in_place::<EncodeError>`, `_Unwind_Resume`, `panic_in_cleanup`, `Reset::drop`) are derived from the held-out registered sibling `0x2700cc0` (`research/work-items/RE-012-node115-transport-shared-encode/records.json`).
2. **16 shared operands for the 383 B FDE** are derived from the held-out registered sibling `0x58619b0` (`research/work-items/RE-012-node115-transport-rejection-placement/records.json`).
3. **All 4 `.rodata` 8-entry cleanup jump tables** (`0x5f3b88`, `0x5f3ba8`, `0x5f3bc8`, `0x935d00`) are located uniquely in `.rodata` by matching `table_va + int32[i] == target_va + compiler_arm[i]` against the rebuilt object's `.rodata` relocation arms.
4. **10 per-instance direct callees** (`with_scheduler` + `2x encode_sized` per 901 B FDE; `encode_in_place` for the 383 B FDE) remain honestly masked.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-tcp-write-encode-peers/verify.py --double-build
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-012-i3911-tcp-write-encode-peers/Cargo.toml
python3 -B -O -m unittest -v tests/test_transport_i3911_tcp_write_encode_peers_115.py
(cd research/work-items/RE-012-i3911-tcp-write-encode-peers && sha256sum -c --quiet MANIFEST.sha256)
```

No full-node identity gate changes; `transport` remains `identity=false`.
