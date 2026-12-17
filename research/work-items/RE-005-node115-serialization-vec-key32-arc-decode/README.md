# RE-005: node #115 `0x232dd30` `<Vec<{[u8; 32], Arc<T>}> as bincode_fork::Decode>::decode` (1 FDE, 605 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), `#![forbid(unsafe_code)]`, `opt-level = 3`, `lto = "thin"`,
  `overflow-checks = true`, `codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`, 0 `crates.io` registry deps
  (reuses the offline vendored workspace of `RE-005-node115-bincode-fork-owned-element-decoders/harness`).

## Observations (offline.log)

- Complete `.eh_frame` `.text` FDE `0x232dd30..0x232df8d` (**605 B**) matched at **553/553 (100.00%)**
  non-relocation bytes (`555/605` raw-equal unlinked, `13` 4-byte relocation spans, `0` non-relocation diffs).
- Element layout: `#[repr(C)] struct KeyArc40Dir([u8; 32], Arc<P1>)` (`size = 40 B = 0x28`, `align = 8`,
  `Arc` niche at `+0x20`, unwindable `Arc` payload triggering `panic_in_cleanup` landing pads).
- Key structural finding: `<Vec<T> as Decode>::decode` delegates through an `#[inline(always)]`
  `decode_vec_with_inline(decoder, T::decode)` helper, reproducing the exact `sub rsp, 0x98` stack-slot
  layout (`Vec` at `+0x08`, `item`/`u64::decode` at `+0x20`, `tmp` at `+0x50`, `Result` at `+0x70`).
- All 13 relocation destinations verified against `artifacts/node/115/hl-node`:
  - `+29`: `0x2cd7ac0` (`node115-fp-w6-serialization-2cd7ac0`, `<u64 as Decode>::decode`)
  - `+175`: `0x64df480` (GOT `_rjem_malloc`)
  - `+314`: `0x2e37230` (`node115-fp-re005-key32-arc-vec-2e37230`, element `Decode::decode`)
  - `+402`: `0x64e5028` (GOT `RawVec::grow_one`)
  - `+493`, `+587`: `0x22fdb10` (`node115-fde-twin-22fdb10`, `drop_in_place<Vec<T>>`)
  - `+521`: `0x642e2a0` (`Location z_forks/bincode-fork/src/de/decoder.rs:93:13`)
  - `+527`: `0x64df848` (GOT `panic_const_sub_overflow`)
  - `+543`: `0x64df498` (GOT `raw_vec::handle_error`)
  - `+564`: `0x64e4cb8` (GOT `Arc::drop_slow`)
  - `+572`, `+601`: `0x64df4c0` (GOT `panic_in_cleanup`)
  - `+595`: `0x63f0a50` (PLT `_Unwind_Resume`)
- Negative controls: 1-CGU build (`602 B`, 73 diffs), direct body without `decode_vec_with_inline` (`599 B`, 324 diffs),
  and 1-bit body corruption are all rejected.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-vec-key32-arc-decode
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_vec_key32_arc_decode_115
```
