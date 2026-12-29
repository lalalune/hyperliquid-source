# RE-002 #11363 Rust Forward-Predicted `.rela.dyn` Wave 7 (Node #115)

Target: Linux x86-64 Node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only; never executed).
Scope: `Part of #11363`. **No gate change.**

## Method (Strictly Forward, Zero `.rela.dyn` Input)

`predict.py --generate` scans offline-compiled `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO objects (`6,019` deduplicated `.o`, `.rlib`, and native C/C++ `.a` archives across `src/hl-node`, sysroot, clean-room MIT probes, and committed clean-room harnesses) and `37` linked `--emit-relocs --no-relax` ELFs without reading Node #115 `.rela.dyn` prior to final blind grading:

1. **Unrelaxed `.got -> .text` (`elf-got->text-near`, `elf-got->text-far1`, `elf-got->text-multi3`, `elf-got->text-ambig`, `o-xobj-got->text`)**: resolves all three x86-64 GOT instruction forms (`0x8B` `mov`, `0xFF 0x15` `call *got`, `0xFF 0x25` `jmp *got`) across bijective `1:1` symbol-to-VA maps shared between linked ELFs, `.o`/`.rlib` CGUs, and sysroot objects.
2. **Unrelaxed `.got -> .rodata` (`elf-got->ro`)**: resolves unique `.rodata` (`>= 12 B`) GOT loads from bijectively matched callers.
3. **Linked & Object `.data.rel.ro -> .text` (`elf-dr->text-uniq`, `elf-dr->text-mcaller`, `o-vt-cgu-tx-256k`, `o-vt-cgu-ro-8k`, `o-vt-text-uniq`, `o-vt-xobj-tx-256k`)**: mirrors both sized symbols (including Itanium C++ `vtable + 16` offsets for RocksDB) and inferred anonymous Rust vtables, verified against on-disk `.data.rel.ro` static bytes.
4. **Normalized `core::panic::Location` & `tracing::Metadata` (`w7-loc16-h1`, `w7-loc16-h2`, `w7-loc16-h3p`, `w7-meta-fstr`)**: normalizes vendored/workspace crate paths to `#115` `z_vendor/` and `z_forks/` layouts with tight majority crate-cluster outlier rejection (`<= 32 KB` cluster span, cross-crate cluster exclusion).
5. **CGU-local `.data.rel.ro -> .rodata` & neighbor chaining (`cgu-dr->ro-uniq`, `dr-loc8k-L6+`, `dr-chain-fwd2p`)**: unique `.rodata` string matching and iterative neighbor/chain propagation.

## Results (Before -> After on `bdf0209e0`)

| Metric | Before Wave 7 | After Wave 7 | Delta |
| --- | ---: | ---: | ---: |
| `.rela.dyn` covered records / total (`60,723` recs, `1,457,352 B`) | `24,655` (`40.6024%`) | `24,851` (`40.9252%`) | **+196** (`+0.3228 pp`) |
| `.rela.dyn` covered bytes / total (`1,457,352 B`) | `591,720 B` | `596,424 B` | **+4,704 B** |
| `R_X86_64_RELATIVE` covered / total (`59,534` recs, `1,428,816 B`) | `24,655` (`41.4133%`) | `24,851` (`41.7425%`) | **+196** (`+0.3292 pp`) |
| Registered `.rela.dyn` shards | `12` | `13` | `+1` (`research/data-windows/rela-dyn-rust-forward-w7.json`) |

- Exact forward predictions: **4,342 / 4,342** (`wrong = 0`, `missing = 0`, `conflicts_excluded = 3`)
- Already covered by prior `.rela.dyn` shards: **4,146**
- Net-new `R_X86_64_RELATIVE` records: **196** (**4,704 B**) across **143** disjoint `.rela.dyn` windows (`0` overlaps)
- `rela.bin` SHA-256: `9d01b2aa3c809dedba25c03640487abe0c6c6596d226d1dece65cc126cb5b49e`
- `relocations.tsv` SHA-256: `b5913cdf1d8db995a09a6bfee210bf77c4f0823168e260903b75eadf5944857c`

| Engine | Net-New Records | Net-New Bytes |
| --- | ---: | ---: |
| `w7-loc16-h1` | 53 | 1,272 B |
| `elf-got->text-near` | 37 | 888 B |
| `elf-dr->text-uniq` | 32 | 768 B |
| `elf-got->text-far1` | 12 | 288 B |
| `o-vt-cgu-tx-256k` | 10 | 240 B |
| `w7-loc16-h2` | 7 | 168 B |
| `elf-dr->text-mcaller` | 6 | 144 B |
| `elf-got->ro` | 6 | 144 B |
| `o-vt-cgu-ro-8k` | 6 | 144 B |
| `o-vt-text-uniq` | 5 | 120 B |
| `o-xobj-got->text` | 5 | 120 B |
| `dr-loc8k-L6+` | 4 | 96 B |
| `w7-meta-fstr` | 3 | 72 B |
| `cgu-dr->ro-uniq` | 2 | 48 B |
| `dr-chain-fwd2p` | 2 | 48 B |
| `elf-got->text-multi3` | 2 | 48 B |
| `w7-loc16-h3p` | 2 | 48 B |
| `elf-got->text-ambig` | 1 | 24 B |
| `o-vt-xobj-tx-256k` | 1 | 24 B |
| **Total** | **196** | **4,704 B** |

### Limitations & Remaining Open `.rela.dyn` Gap

After Wave 7, `34,683` `R_X86_64_RELATIVE` records (`832,392 B`) remain open in Node #115 `.rela.dyn`, primarily: (a) first-party and vendored-crate `serde_core::de::Expected` / `rmp-serde` ZST vtables whose `23-25 B` `expecting()`/`fmt()` methods appear in `2-30+` CGU copies, (b) generic `core`/`alloc`/`serde` `ff 15` GOT callees whose exact monomorphizations are not yet instantiated in `src/hl-node`, and (c) `h2 0.3.26` / `hyper 0.14.29` `DefaultCallsite <-> Metadata` pairs whose exact crate patch versions are absent from the offline cache. Every Wave 7 sub-engine enforces strict `0` wrong / `0` missing; candidate rules that produced even a single false positive during blind grading (e.g., unconstrained multi-caller GOT matching) were disabled rather than weakened.

## Verification

Run from the repository root:

```bash
(cd research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7 && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/predict.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/predict.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_rela_dyn_rust_forward_w7_115.py
```
