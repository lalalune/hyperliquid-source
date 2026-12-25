# RE-010 Node #115 `action-wire` Clean-Room Reconstruction: `0x3914f90` (`714 B`)

- **Component:** `risk`, dependency `vendored-crates` (corrected 2026-12-25; first registered under `action-wire`). The only caller is the rayon
  helper `0x3ebfb40` (risk, `RE-007-i3912-scan-bridge-helpers`), entered from `0x3d9e390`, from the map collect `0x3c6d7b0`, whose only caller is
  `0x3bf6520` (risk, cleanup of empty spot users). No callee is action-wire. The equal folds `0x3914420`, `0x3914680` and `0x3914de0` carry the same owner.
  `records.json` keeps the first label.
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Window:** `0x3914f90..0x391525a` (`714 B`, `rayon::iter::plumbing::Producer::fold_with` over `IndexMap<Key, State>` `0x70`-byte buckets for spot user prune filter-map)
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, 100% offline path-vendored Cargo workspace (`0` `registry+`/`source = ` entries in `harness/Cargo.lock`).
- **Result:**
  - `rebuilt.bin` (`714 B`, SHA-256 `4e414dd23889c45f934d2e7b8b020558eb4625db0d832571e27ecf93bda67ccd`): **0 non-relocation byte diffs** (`678/678` bytes outside the 9 compiler-emitted 4-byte ELF relocations identical).
  - `placed.bin` (`714 B`, SHA-256 `69dbc4b255beb9ca5ed77c1b138c7dc0c7ddfabb7f2454d3b0c912ff12d824dc`): **714/714 B raw-equal** to node #115 after placing ONLY the 9 audited 4-byte ELF relocation fields (`6 PLT32` + `3 GOTPCREL`, `0` non-relocation bytes modified).
  - Unwind (`tools/unwind_compare_115.py`): **`result equal`** (`range`, `cfa`, `cie`, `personality`, `lsda`, `types` all `equal`).

## Reproduce

```sh
(cd research/work-items/RE-010-node115-agy-action-wire-prune-fold-3914f90 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-010-node115-agy-action-wire-prune-fold-3914f90/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_action_wire_prune_fold_3914f90_115.py
```
