# RE-012-i3911-net-utils-maybe-block-in-place-wave3

Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO reconstruction and
strict zero-peeking relocation placement for four previously uncovered Linux
x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`transport` (`net_utils/src/tcp/typed.rs`) inlined-`DecoderImpl`
`maybe_block_in_place` FDEs (`+5,411 B`, `0` non-relocation diffs).

## Reconstructed Node #115 FDEs

Each FDE inlines `bincode_fork::decode_from_slice` (`z_forks/bincode-fork/src/lib.rs:171:22`,
`slice.len() - dec.reader.slice.len()` under `overflow-checks = true`) into
`maybe_block_in_place(move || decode_from_slice::<D>(bytes, Config { limit: Some(*limit) }).map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n))), blocking)`:

| Window ID | Start VA | End VA | Size | Relocations Placed | Remaining Masked | Non-Reloc Diffs |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `node115-i3911-net-utils-bip-4e465a0` | `0x4e465a0` | `0x4e46b47` | `1,447 B` | `34 / 44` | `10` | `0` |
| `node115-i3911-net-utils-bip-4e48760` | `0x4e48760` | `0x4e48cb4` | `1,364 B` | `34 / 44` | `10` | `0` |
| `node115-i3911-net-utils-bip-4e49490` | `0x4e49490` | `0x4e49960` | `1,232 B` | `34 / 44` | `10` | `0` |
| `node115-i3911-net-utils-bip-4e4a1e0` | `0x4e4a1e0` | `0x4e4a738` | `1,368 B` | `30 / 36` | `6` | `0` |
| **Total** | — | — | **`5,411 B`** | **`132 / 168`** | **`36`** | **`0`** |

## Zero-Peeking Relocation Oracles

No bytes of the four target `.text` windows are read during relocation
placement:

1. All shared Tokio/std/panic/TLS/GOTTPOFF addresses (`121` sites) are read
   from the held-out registered `0x4e45a30` witness in
   `research/work-items/RE-001-node115-blocking-references/comparison.json`.
2. `core::panicking::panic_const::panic_const_sub_overflow@GOT` (`0x64df848`,
   `11` sites) is read from the held-out registered `fees` witness
   `research/work-items/RE-001-i3913-fees-serde-debug-refs/comparison.json`.
3. Per-closure `with_scheduler` (`4`), per-type `D::decode` (`12`), per-type
   `drop_in_place<D>` (`9`), and the two-copy `.data.rel.ro`
   `z_forks/bincode-fork/src/lib.rs:171:22` `PanicLocation` (`11`) remain
   explicitly masked (`36` sites total).

## Verification

- `#![forbid(unsafe_code)]`, offline locked 17-crate Cargo graph
  (`tokio = "=1.53.1"`, `parking_lot = "=0.12.3"`, zero `signal-hook-registry`).
- `cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave3/Cargo.toml`
- `python3 -O -B research/work-items/RE-012-i3911-net-utils-maybe-block-in-place-wave3/verify.py --double-build`
- `python3 -O -B -m unittest tests/test_transport_i3911_net_utils_maybe_block_in_place_wave3_115.py`
