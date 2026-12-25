# RE-002 #11391: extended LLVM optimizer and rustc `-C` codegen flag pairs against node #115

- Component ID: `foundation` (build provenance; extends `RE-002-i11391-llvm-knob-pairs` for `profile.rustflags` and `profile.llvm_inliner_options`).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: independently authored MIT probe `RE-002-node115-deps-wave-requests` (`Cargo.lock` offline, vendored crates from `src/*/vendor` only). Nothing was downloaded or executed.
- Claim status: observation (22 controlled offline builds, two independent sets of 11 variants, compared with `#115` under relocation masks) and scoped inferences below. No byte window, coverage or progress gate is added.
- Scope included: the top four previously untested LLVM optimizer flags appearing in `#115` work-item recipes (`-inline-instr-cost=7`, `-simplifycfg-sink-common=false`, `-force-import-all`, `-rotation-max-header-size=4`), four untested rustc `-C` codegen flags (`-C no-vectorize-loops`, `-C no-vectorize-slp`, `-C code-model=medium`, `-C symbol-mangling-version=v0`), and two restated-default no-op controls (`-C code-model=small`, `-C llvm-args=-inline-instr-cost=5`).
- Scope excluded: PGO, per-package overrides on crates not instantiated by the probe, and the open-ended space of untested LLVM flags.

## Question

`RE-002-i11391-llvm-knob-pairs` excluded five inliner/ThinLTO-import knobs and posed the next question: do the remaining frequently occurring LLVM optimizer flags (`-inline-instr-cost`, `-simplifycfg-sink-common`, `-force-import-all`, `-rotation-max-header-size`) and untested rustc `-C` codegen flags (`code-model`, loop/SLP vectorization, `symbol-mangling-version`) reproduce `#115` or move away from it?

## Method

`ext_build.sh` builds `RE-002-node115-deps-wave-requests` offline with `rustc 1.95.0 (59807616e 2026-04-14)` at the inferred `#115` profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `panic = "unwind"`, `debug-assertions = false`, `-C save-temps`), adding exactly one flag per variant across two independent target directories (`work/i11391-ext` and `work/i11391-ext2`). `ext_compare.py` compares linked post-ThinLTO functions against the 250 registered harness records and all 135,313 `#115` FDEs under each function's own 4-byte `PC32`/`PLT32`/`GOTPCREL(X)` relocation masks, runs a corrupted-first-byte control on every record, and counts functions emitting non-small-model relocations (such as 8-byte `GOTOFF64`/`GOTPC64`).

## Results (`ext-pairs.json`, identical across both build sets)

| Variant | Added flag | Records (of 250) | Lost / Gained | #115 FDEs matched | Matched bytes | Base-only / Variant-only | Non-small reloc funcs | Same code as base |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `base` | *(none)* | **229** | — | **28,990** | 9,668,428 | — | 14 | yes |
| `cm-small` | `-C code-model=small` | 229 | 0 / 0 | 28,990 | 9,668,428 | 0 / 0 | 14 | yes |
| `iic5` | `-C llvm-args=-inline-instr-cost=5` | 229 | 0 / 0 | 28,990 | 9,668,428 | 0 / 0 | 14 | yes |
| `iic7` | `-C llvm-args=-inline-instr-cost=7` | 35 | 203 / 9 | 6,806 | 2,739,141 | 22,294 / 110 | 14 | no |
| `sink-false` | `-C llvm-args=-simplifycfg-sink-common=false` | 39 | 190 / 0 | 26,522 | 5,093,390 | 2,540 / 72 | 14 | no |
| `fia` | `-C llvm-args=-force-import-all` | 190 | 40 / 1 | 28,505 | 9,100,357 | 542 / 57 | 14 | no |
| `rot4` | `-C llvm-args=-rotation-max-header-size=4` | 229 | 0 / 0 | 28,352 | 9,173,071 | 638 / 0 | 14 | no |
| `novec-loops` | `-C no-vectorize-loops` | 229 | 0 / 0 | 28,982 | 9,661,239 | 8 / 0 | 14 | no |
| `novec-slp` | `-C no-vectorize-slp` | 192 | 37 / 0 | 28,486 | 7,817,491 | 504 / 0 | 14 | no |
| `cm-medium` | `-C code-model=medium` | 51 | 178 / 0 | 7,619 | 2,688,973 | 21,371 / 0 | **2,134** | no |
| `mangle-v0` | `-C symbol-mangling-version=v0` | 229 | 0 / 0 | 28,993 | 9,679,337 | 3 / 6 | 14 | no |

Zero corrupted-first-byte record targets are reproduced in any variant. The 14 non-small-relocation functions in `base` carry TLS relocations (`GOTTPOFF`); `-C code-model=medium` adds 2,120 functions with 8-byte medium-model relocations that do not appear in `#115`.

## Inferences

- **`code-model = small` (default) is inferred.** `-C code-model=small` is byte-identical to `base`, whereas `-C code-model=medium` loses 178/229 records and 21,371 whole-image FDEs (0 gained) while emitting 2,134 non-small-model relocation functions.
- **Default loop and SLP vectorization are inferred.** Disabling SLP vectorization (`-C no-vectorize-slp`) loses 37/229 records and 504 whole-image FDEs (1.85 MB, 0 gained); disabling loop vectorization (`-C no-vectorize-loops`) loses 8 whole-image FDEs (7,189 B, 0 gained).
- **Default LLVM optimizer settings are inferred for all four additional tested flags.** `-inline-instr-cost=5` is byte-identical to `base`; `-inline-instr-cost=7` loses 203 records and 22,294 FDEs, `-simplifycfg-sink-common=false` loses 190 records and 2,540 FDEs, `-force-import-all` loses 40 records and 542 FDEs, and `-rotation-max-header-size=4` loses 638 FDEs (0 gained). Every gained record in `iic7`/`fia` is already produced by default-option builds of the probe at other unit counts.
- **`symbol-mangling-version` (`legacy` vs `v0`) cannot be told from the set of matched functions.** Correction: it can be told from their order, which gives legacy ([RE-002-i11391-rustflags-pairs](../RE-002-i11391-rustflags-pairs/README.md)). The original finding follows. `#115` has no `.symtab`; switching to `v0` reproduces the exact same 229/250 records and 28,993 vs 28,990 whole-image FDEs (a 3-vs-6 CGU-partitioning difference from mangled-symbol hash ordering), so neither value is falsified by stripped machine code.

## Reproduce

```sh
p=research/work-items/RE-002-i11391-extended-codegen-pairs
bash $p/ext_build.sh
OUT=$PWD/work/i11391-ext2 bash $p/ext_build.sh
python3 -B $p/ext_compare.py work/i11391-ext work/i11391-ext2 --write
python3 -B $p/verify.py --rebuild-root work/i11391-ext2
```

Raw output is recorded in [offline.log](offline.log).
