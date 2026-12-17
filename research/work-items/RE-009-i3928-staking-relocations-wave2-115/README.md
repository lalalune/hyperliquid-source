# RE-009-i3928-staking-relocations-wave2-115

Strictly zero-peeking relocation placement for **99** registered first-party Linux x86-64 Node #115 `staking` (`#3928`) windows (**`484,962 B`**, strictly disjoint from all prior `staking` relocation packets).

## Target & Results

- Artifact: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- Component: `staking` (`#3928`)
- Windows upgraded: **99** (`484,962 B`)
- Relocations placed (zero-peeking): **3424 / 6457** (`3033` remaining)
- Raw-equal bytes: **`460,078` -> `473,129 B` (`+13,051 B`, `97.56%`)**
- Newly 100.00% raw-equal windows: **+8**

## Zero-Peeking Provenance

Every placed relocation in `specs.json` resolves strictly from ELF dynamic/PLT/GOT metadata (`.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE -> foundation`) or disjoint registered `foundation` windows. Target `.text` bytes are never read during placement and are consulted only post-placement for `byte_progress.compare` verification and negative controls (`shift_4b`, `bitflip_1b`, `reloc_shift_8b`, `wrong_digest`).

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3928-staking-relocations-wave2-115/rebuild.py --rebuild --check
python3 -B -O -m unittest -v tests/test_staking_i3928_relocations_wave2_115.py
```
