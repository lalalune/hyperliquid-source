# RE-008-i3926-core-logic-wave1

Clean-room Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`consensus` (`#3926`) reconstruction of **20 previously uncompared first-party `drop_in_place` /
`Box::drop` FDEs (`1,863 B`)** at **zero non-relocation byte diffs**.

## Method & Scope

- **Harness:** `consensus_harness/` (`#![forbid(unsafe_code)]`, 3-crate workspace `base_stub` / `l1_stub` / `main_stub`, locked offline `tikv-jemallocator = "=0.6.0"`).
- **Compiler:** `cargo +1.95.0 rustc -p main_stub --release --offline --locked -- -C save-temps` (`opt-level=3`, `lto="thin"`, `overflow-checks=true`, `codegen-units=16`).
- **20 Reconstructed First-Party `consensus` FDEs (`1,863 B`, 0 non-relocation diffs):**
  - `L1Map` drops (no-drop & unwinding value layouts): `0x2777090` (39 B), `0x2de0410` (39 B), `0x4debeb0` (57 B `Option<L1Map>`), `0x2ddff80` (102 B), `0x2de5f30` (102 B), `0x2ddcb80` & `0x5a40290` (108 B × 2), `0x2ddee30` (110 B), `0x2de3ac0` & `0x2de54f0` (113 B × 2 `(NoDrop24, L1Map)`).
  - `L1MapIntoIter` drops: `0x5a3f700`, `0x5b19ab0`, `0x5b1a6c0`, `0x5b1a940` (90 B × 4).
  - `VecDeque` / `Box` / `Arc` / triplet drops: `0x4f2d710` (90 B `Box<Struct376>::drop`), `0x4f30e10` & `0x5b15a00` (92 B × 2 `VecDeque<Drop>`), `0x29f52d0` (95 B `(Vec<u8>, Arc, Drop)`), `0x2aacdb0` (95 B `[Drop448; 3]`), `0x29f2ba0` (148 B `(Arc, Arc, Arc)`).

## Verification

```bash
python3 -O research/work-items/RE-008-i3926-core-logic-wave1/verify.py --self-test --rebuild
python3 -O -m unittest -v tests/test_consensus_i3926_core_logic_wave1_115.py
```
