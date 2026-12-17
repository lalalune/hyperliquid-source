# RE-009-i3923-abci-relocations

Zero-peeking independent relocation placements across the 139 pre-Batch-2 first-party `abci`
windows in Linux x86-64 node #115 (GitHub issue #3923).

## Target & Environment

- Target ELF: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Environment: Python `3.14.10`, Capstone `5.0.7`
- Component: `abci` (strictly disjoint from Batch 2 `RE-009-i3923-state-save-and-link`)
- Acceptance gate impact: `identity` remains `false` (interim relocation placement batch)

## Method (Strict Zero-Peeking Discipline)

`rebuild.py` strictly separates prediction from evaluation:

1. **Phase 1 (Held-out witnesses & ELF metadata only):** Reads only ELF dynamic tables
   (`.dynsym`, `.dynstr`, `.rela.dyn`, `.rela.plt`, `.plt`, `.rodata`, `.data.rel.ro`) and
   pre-swarm immutable non-`abci` (`component != "abci"`) windows in `research/byte-windows.json`
   matching `^RE-\d+-node115-`. Never reads any `abci` target `.text` displacements or recorded
   target VAs.
2. **Phase 2 (Frozen predictions):** Computes relocation destination VAs for the 139 pinned
   pre-Batch-2 `abci` windows across 17 packets using only independent rules:
   - `rodata_expecting_uniq` (23) & `rodata_expecting_reg3` (9): whole-description `.rodata`
     literal matching for `Visitor::expecting` FDEs (3-region-banded rule verified 105/108 on
     held-out non-`abci` windows).
   - `dr_slice_reg3` (11): `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn`
     `R_X86_64_RELATIVE` entries.
   - `nv_serde_err` (11), `nv_from_utf8_lossy` (8), `nv_got_sdallocx` (41),
     `nv_plt_unwind_resume` (9): held-out non-`abci` `serde` / runtime witnesses (with
     `unknown_field` vs `unknown_variant` disambiguated by each helper's own `.rodata` string).
   - `nv_ser_got` (31) & `rodata_ser_lit` (3): held-out non-`abci` `Serialize` GOT witnesses
     and unique `.rodata` string literals paired with unlinked `lea` + length immediates.
   - `nv_w4_sig_global` (71): held-out non-`abci` `wave4` `Debug::fmt` `(size, reloc_sig)`
     invariant slots (100% leave-one-component-out validated on non-`abci` windows: `281/281`).
   - `dep_sym_got_uniq` (91), `dep_sym_plt_uniq` (15), `elf_plt_sym` (18): pure unlinked
     compiler `.o` `source_symbol` names resolved strictly against `.rela.plt`/`.plt` and
     pre-swarm non-`abci` matched `rust-core`/`rust-alloc`/`rust-std`/`vendored-crates`/
     `native-libraries` windows + `.rela.dyn` `.got` entries.
3. **Phase 3 (Evaluation & negative controls):** Evaluates frozen predictions against target
   `artifacts/node/115/hl-node` `.text`. Every accepted slot must match all 4 target bytes and
   overwrite exact `00 00 00 00` compiler placeholder bytes. The 3 mismatched frozen trials
   (`dep_sym_got_uniq` on `core::fmt::Arguments::fmt` where node #115 carries a second copy)
   are honestly preserved in `rejected.bin`, reverted to `00 00 00 00`, and kept masked in
   `surviving_relocations`.

## Results

- Eligible `abci` windows scanned: `139` (`36,486 B`) across 17 pinned pre-Batch-2 packets
- Upgraded `abci` windows: **`126 / 139`** (`33,320 B`)
- Newly 100% raw-equal `abci` FDEs (`relocations: null`): **`47`** (`3,573 B`), moving `abci`
  `raw_equal_windows` from **`0 -> 47`**
- Relocations placed: **`341 / 344`** accepted (`99.13%`), **`3`** honestly rejected and kept masked
- Raw-equal bytes gained: **`+1,300 B`** (`29,134 -> 30,434 B` across upgraded windows; `-1,364 B`
  masked relocation bytes across `abci`: `4,936 -> 3,572 B`)
- Negative & corruption controls:
  - `+8`-byte destination shift rejected: **`341 / 341`**
  - `1`-bit opcode flip rejected: **`126 / 126`**
  - Exact reversibility to unlinked compiler bytes: **`126 / 126`**
  - Honestly rejected frozen trials archived in `rejected.bin`: **`3 / 3`**
- Post-merge idempotency: verified via `HL_BYTE_WINDOWS_PATH` against the merged registry.

## Verification Commands

```bash
(cd research/work-items/RE-009-i3923-abci-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-i3923-abci-relocations/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_abci_i3923_relocations_115.py
```
