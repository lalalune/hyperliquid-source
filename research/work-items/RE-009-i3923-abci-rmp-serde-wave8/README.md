# RE-009-i3923-abci-rmp-serde-wave8

Clean-room Rust 1.95.0 reconstruction of **33 previously uncompared first-party Node #115 `abci` (#3923) `rmp_serde::encode::Compound::serialize_field` FDEs (`+10,686 B`, `0` non-relocation diffs)** targeting Linux x86-64 Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Compiler & profile:** `rustc 1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, offline `--locked` (`rmp-serde = "=1.3.0"`, `rmp = "=0.8.15"`, `serde = "=1.0.228"`, `tikv-jemallocator = "=0.6.0"`).
- **Key finding:** Node #115 serializes ABCI state structs via `rmp_serde::to_vec_named` / `rmp_serde::to_vec` (`FallibleWriter(Vec<u8>)` with `try_reserve` + `ErrorKind::OutOfMemory`), emitting monomorphized `Compound::serialize_field` helpers across 20 distinct clean-room struct/enum/niche shapes:
  - `HilConfig` (`714 B × 2 = 1,428 B`): `0x2ce7240`, `0x5677610`
  - `ChainMempool` (`431 B × 2 = 862 B`): `0x2a1d030`, `0x5678810`
  - `RField` (`407 B × 2 = 814 B`): `0x293dae0`, `0x5b6aa70`
  - `Option<Time>` (`339 B × 2 = 678 B`): `0x2940b60`, `0x5b68680`
  - `Option<Newtype(u64)>` (`333 B × 8 = 2,664 B`): `0x233a1b0`, `0x5b6b9f0`, `0x2a1d600`, `0x2ce6e40`, `0x5678520`, `0x2cea010`, `0x56774c0`, `0x2ceabe0`
  - `Option<Address>` (`328 B × 1 = 328 B`): `0x5677fc0`
  - `Option<NicheU64At0>` (`325 B × 2 = 650 B`): `0x2339870`, `0x5b68aa0`
  - `Option<u64>` dynamic key (`324 B × 1 = 324 B`): `0x5675090`
  - `Option<NicheBoolAt8Col>` (`316 B × 2 = 632 B`): `0x2ce8220`, `0x5674ef0`
  - `Option<f64>` dynamic key (`311 B × 2 = 622 B`): `0x2ce85b0`, `0x5678670`
  - `Option<NicheU32Eq2>` dynamic key (`304 B × 2 = 608 B`): `0x2ce80f0`, `0x5673520`
  - `bool` key `"pdl"` (`290 B × 1 = 290 B`): `0x2b70c30`
  - `Mode3` (`212 B × 1 = 212 B`): `0x56764b0`
  - `Newtype(u64)` key-len 22 (`138 B × 1 = 138 B`): `0x56771f0`
  - `Newtype(f64)` key-len 3 (`125 B × 2 = 250 B`): `0x2ceaa20`, `0x5676f00`
  - `Time` dynamic key (`93 B × 2 = 186 B`): `0x2ce8ab0`, `0x5676bd0`

## Reproduction

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-rmp-serde-wave8/verify.py --self-test --rebuild
python3 -B -O -m unittest tests/test_abci_i3923_rmp_serde_wave8_115.py
```
