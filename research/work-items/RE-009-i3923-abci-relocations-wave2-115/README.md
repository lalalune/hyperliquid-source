# RE-009-i3923-abci-relocations-wave2-115

Strictly zero-peeking relocation placement for **613** registered first-party Linux x86-64 Node #115 `abci` (`#3923`) windows (**`418,174 B`**, strictly disjoint from all prior `abci` relocation packets).

## Target & Results

- Artifact: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- Component: `abci` (`#3923`)
- Windows upgraded: **613** (`418,174 B`)
- Relocations placed (zero-peeking): **4073 / 7812** (`3739` remaining)
- Raw-equal bytes: **`388,446` -> `404,091 B` (`+15,645 B`, `96.63%`)**
- Newly 100.00% raw-equal windows: **+24**

## Zero-Peeking Provenance

Every placed relocation in `specs.json` resolves strictly from ELF dynamic/PLT/GOT metadata (`.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE -> foundation`) or disjoint registered `foundation` windows. Target `.text` bytes are never read during placement and are consulted only post-placement for `byte_progress.compare` verification and negative controls (`shift_4b`, `bitflip_1b`, `reloc_shift_8b`, `wrong_digest`).

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-relocations-wave2-115/rebuild.py --rebuild --check
python3 -B -O -m unittest -v tests/test_abci_i3923_relocations_wave2_115.py
```
