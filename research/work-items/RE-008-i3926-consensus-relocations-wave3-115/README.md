# RE-008-i3926-consensus-relocations-wave3-115

Strictly zero-peeking relocation placement for **102** registered first-party Linux x86-64 Node #115 `consensus` (`#3926`) windows (**`32,096 B`**, strictly disjoint from all prior `consensus` relocation packets).

## Target & Results

- Artifact: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- Component: `consensus` (`#3926`)
- Windows upgraded: **102** (`32,096 B`)
- Relocations placed (zero-peeking): **438 / 744** (`306` remaining)
- Raw-equal bytes: **`29,276` -> `30,914 B` (`+1,638 B`, `96.32%`)**
- Newly 100.00% raw-equal windows: **+62**

## Zero-Peeking Provenance

Every placed relocation in `specs.json` resolves strictly from ELF dynamic/PLT/GOT metadata (`.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE -> foundation`) or disjoint registered `foundation` windows. Target `.text` bytes are never read during placement and are consulted only post-placement for `byte_progress.compare` verification and negative controls (`shift_4b`, `bitflip_1b`, `reloc_shift_8b`, `wrong_digest`).

## Verification

```bash
python3 -B -O research/work-items/RE-008-i3926-consensus-relocations-wave3-115/rebuild.py --rebuild --check
python3 -B -O -m unittest -v tests/test_consensus_i3926_relocations_wave3_115.py
```
