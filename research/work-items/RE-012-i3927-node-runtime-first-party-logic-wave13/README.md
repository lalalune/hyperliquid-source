# RE-012-i3927-node-runtime-first-party-logic-wave13

- **Target:** Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component:** `node-runtime` (GitHub Issue #3927).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, 100% offline path-vendored dependencies (0 `crates.io` registry entries in `harness/Cargo.lock`), `#![forbid(unsafe_code)]`.

## Scope

Reconstructs **15 brand-new, strictly disjoint first-party `node-runtime` `.eh_frame` FDEs (+5,041 B, 0 non-relocation diffs)** across 11 clean-room Rust templates:

1. `<BTreeSet<Ipv4Addr> as Debug>::fmt` (`0x5431a50`, 181 B — `src/node-runtime/src/gossip_config.rs`)
2. `drop_in_place::<Option<Inner188>>` (`0x2c83070`, `0x5a3b6a0`, 2 x 188 B = 376 B)
3. `connections::cond_read` (`0x5646000`, 79 B — `parking_lot::RwLock::read` gated on `bool`)
4. `connections::read_count` (`0x4fac6a0`, 108 B — `Arc<RwLock<Inner>>::read().count`)
5. `connections::acquire_permit` (`0x4fac710`, 203 B — `Arc<RwLock<L1Map<Ipv4Addr, usize>>>` permit acquisition)
6. `connections::<Permit as Drop>::drop` (`0x4fb52e0`, 341 B — `L1Map` occupied entry decrement/remove)
7. `connections::contains_ip` (`0x4fac7e0`, 362 B — `Arc<RwLock<L1Map<Ipv4Addr, (usize, u64)>>>::contains_key`)
8. `startup_output::validate_replica_cmd` (`0x5659830`, 369 B — `actions` / `recent-actions` / `actions-and-responses` clap validator closure)
9. `<ThreadRng as Rng>::gen_range::<usize, RangeInclusive<usize>>` (`0x2933eb0`, `0x5a8a350`, 2 x 652 B = 1,304 B)
10. `candidates::shuffle_deque` (`0x2cad810`, `0x5646050`, 2 x 408 B = 816 B — Fisher-Yates shuffle on `VecDeque<u32>`)
11. `<(Option<T>, Option<T>) as Debug>::fmt` (`0x4e00690`, `0x4e00860`, 2 x 451 B = 902 B)

## Verification

- `python3 research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave13/verify.py --self-test`
- `python3 research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave13/verify.py --double-build --rust-tests`
- `python3 -m unittest tests.test_node_runtime_wave13_115`
