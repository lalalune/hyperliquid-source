# RE-002 #11363 Rust Forward-Predicted `.rela.dyn` Wave 6 (Node #115)

Target: Linux x86-64 Node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Method (Strictly Forward, Zero `.rela.dyn` Input)

`predict.py --generate` scans compiled `rustc 1.95.0` ThinLTO `.o` objects (`30,747` objects across workspace builds, `.rlib` archives, and harnesses) and `39` linked ELFs without reading Node #115 `.rela.dyn` until final verification:

1. **Jump-table-clean CGU-local `.data.rel.ro -> .rodata` (`cgu-dr->ro-uniq`, `cgu-loc8k-*`, `cgu-loc32k-L6`)**: excludes PC32 jump-table sections from `.rodata` CGU anchors and guards multi-hit `.text` functions with exact sibling-string coherence (`8 KB`) or tight single-string radius (`4 KB`).
2. **Iterative `.data.rel.ro` neighbor propagation (`dr-loc8k-*`, `dr-concat-loc`, `dr-chain-closed`, `dr-chain-fwd2p`, `dr-chain-bwd6`, `dr-sandwich`)**: untruncated local-window search, contiguous multi-slot `&str` run concatenation, and exact 0-gap chaining.
3. **Forward-discovered merged `.rodata.cst4/8/16/32` sub-bands (`merged-.rodata.cst*`)**: alignment-constrained unique resolution inside forward-anchored merged constant pools.
4. **CGU-local vtable method disambiguation (`vt-cgu-ro-8k`, `vt-text-uniq`)** and **linked `--emit-relocs` unrelaxed `.got -> .text` (`hlnode-got->text`, `w4-elf-got->.text(1A)`)**.

## Results

- Exact forward predictions: **4,836 / 4,836** (`wrong = 0`, `missing = 0`, `conflicts_excluded = 0`)
- Already covered by prior shards: **3,563**
- Net-new `R_X86_64_RELATIVE` records: **1,273** (**30,552 B**) across **434** disjoint `.rela.dyn` windows
- `rela.bin` SHA-256: `ee98303b12f512e7c21d0918947c49fdf1df32d3d7be162af8f0bbafecce4eac`

| Engine | Net-New Records | Net-New Bytes |
| --- | ---: | ---: |
| `cgu-dr->ro-uniq` | 104 | 2,496 B |
| `cgu-loc32k-L6` | 2 | 48 B |
| `cgu-loc8k-L3` | 17 | 408 B |
| `cgu-loc8k-L6` | 160 | 3,840 B |
| `dr-chain-bwd6` | 120 | 2,880 B |
| `dr-chain-closed` | 8 | 192 B |
| `dr-chain-fwd2p` | 11 | 264 B |
| `dr-concat-loc` | 150 | 3,600 B |
| `dr-loc8k-L3-5` | 40 | 960 B |
| `dr-loc8k-L6+` | 380 | 9,120 B |
| `dr-sandwich` | 9 | 216 B |
| `hlnode-got->text` | 7 | 168 B |
| `merged-.rodata.cst16` | 29 | 696 B |
| `merged-.rodata.cst32` | 6 | 144 B |
| `merged-.rodata.cst4` | 85 | 2,040 B |
| `merged-.rodata.cst8` | 95 | 2,280 B |
| `vt-cgu-ro-8k` | 29 | 696 B |
| `vt-text-uniq` | 5 | 120 B |
| `w4-elf-got->.text(1A)` | 16 | 384 B |

## Verification

```bash
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w6/predict.py --check
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w6/predict.py --self-test
python3 -O -B -m unittest tests.test_i11363_rela_dyn_rust_forward_w6_115
```
