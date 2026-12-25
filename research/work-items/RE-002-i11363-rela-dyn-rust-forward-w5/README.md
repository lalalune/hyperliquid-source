# RE-002 (#11363): `.rela.dyn` Rust Forward Wave 5 (Node #115)

Target: Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the target binary is never executed.

## Method (Strictly Zero-Peeking Forward Prediction)

`predict.py --generate` predicts `R_X86_64_RELATIVE` records strictly forward
from compiled `rustc 1.95.0` ThinLTO `.o` objects (`16,478` scanned) and
linked `--emit-relocs` ELFs (`647` scanned) with **zero Node #115 `.rela.dyn`
input prior to final exact-byte verification**:

1. **`tracing` deep forward engine:** Anchors `120 B` `tracing::Metadata` structs
   across all 5 log levels (`0..4`) via compiled signatures and `.rodata` locality;
   clusters per-CGU `Metadata` blocks delimited by `48 B` `[0, 24, 8, 0, 0, 0]`
   `Callsite` vtables; forward-predicts `Metadata+72 -> Callsite vtable`,
   `Callsite vtable+24 -> DefaultCallsite::set_interest` (unique `24 B` `1A` match),
   `Metadata+48 -> Field names`, and `Field names -> .rodata`.
2. **`.o` CGU-local `.data.rel.ro -> .rodata` + iterative `.data.rel.ro` neighbor-CGU + `o-got->text`:**
   Matches compiled `.text` functions (`1A + 1B_ro` and bounded multi-copy `<=200`
   for strict-disk `.data.rel.ro`), verifies non-relocated `.data.rel.ro` bytes and
   zero-on-disk relocation slots strictly, disambiguates non-merged `.rodata` `&str`
   targets using tight non-merged CGU-local `.rodata` anchors (`<=8 KB` / `<=32 KB`)
   plus 4-round iterative `.data.rel.ro` neighbor-CGU propagation (`+-2 KB`), and
   emits unique same-object unrelaxed `.got -> .text` slots.
3. **Linked `--emit-relocs` `1A + 1B_ro` `.got -> .text`:** Anchors functions in
   compiled linked ELFs via `1A + 1B_ro` and predicts unrelaxed indirect-load
   (`0x8b`/`0xff`) `.got -> .text` slots whose target symbol resolves uniquely.

## Result

- **Exact forward predictions:** `5,379 / 5,379` (`wrong = 0`, `missing = 0`, `conflicts_excluded = 6`)
- **Already covered by prior shards:** `1,777`
- **Net-new registered:** **`3,602` `R_X86_64_RELATIVE` records (`86,448 B`)** across **`1,993` disjoint `.rela.dyn` windows**
- **`rela.bin` SHA-256:** `61d38a12a2d6b23120fe7784315254a8f68eb8ad89b068b4d81ff4481fc2f0ff`
- **Corruption controls (`--self-test`):** `5/5` rejected (`r_offset`, `r_info`, `r_addend`, address shift, SHA-256 tamper).

## Verify

```sh
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w5/predict.py --check
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w5/predict.py --self-test
python3 -O -B -m unittest -v tests.test_i11363_rela_dyn_rust_forward_w5_115
```
