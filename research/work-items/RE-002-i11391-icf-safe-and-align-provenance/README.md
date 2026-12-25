# RE-002 #11391: LLD `--icf=safe` vs `--icf=none` discriminator and `#115` section-alignment provenance

- Component ID: `foundation` (build provenance: linker folding and ELF output section alignments).
- Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: **observation** (two-run deterministic controlled `rustc 1.95.0` / `rust-lld 22.1.2` / Ubuntu `GCC 13.3.0` builds plus pinned `#115` ELF reads) and scoped inferences below. No byte window, coverage, or acceptance gate is added; nothing is executed.

## Questions resolved

1. **Linker folding (`RE-002-node115-i11391-b` next question):** `RE-002-node115-i11391-b` excluded `--icf=all` using address-taken vtable dispatch copies, leaving `--icf=safe` vs `--icf=none` (default) open. Can direct-call-only duplicate functions separate `--icf=safe` from `--icf=none` under `rustc 1.95.0` + `rust-lld 22.1.2`?
2. **Remaining `section_align` differences in integrated `hl-node` (`RE-002-i11391-hl-node-link-layout`):** `hl-node` matches `19/22` `link_compare.py` properties, `12/12` TLS-aware segments, `7/7` `DT_NEEDED`, `.gcc_except_table`-before-`.rodata`, `.shstrtab`, and `4/4` `.comment` stamps, differing in `section_align` only for `.text` (`256` vs `64`), `.rodata` (`128` vs `64`), and `.bss` (`64` vs `32`). Which input sections explain all six high-alignment output sections of `#115`?

## Results (`report.json`, two independent runs byte-identical)

### 1. LLD ICF (`default`, `--icf=none`, `--icf=safe`, `--icf=all`)

| `rustc 1.95.0` input | `.llvm_addrsig` emitted | `default` (direct / taken) | `--icf=none` (direct / taken) | `--icf=safe` (direct / taken) | `--icf=all` (direct / taken) | `safe` ELF == `none` ELF |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| Default (no `-addrsig`) | **no** | 2 / 2 | 2 / 2 | **2 / 2** | 1 / 1 | **yes (byte-identical)** |
| `-C llvm-args=-addrsig` | **yes** | 2 / 2 | 2 / 2 | **1 / 1** | 1 / 1 | **no** |

- **Why `--icf=safe` alone is provably indistinguishable from `--icf=none`:** Default `rustc 1.95.0` emits **zero** `SHT_LLVM_ADDRSIG` (`.llvm_addrsig`) sections (confirmed on both `--emit=obj` and all 209 post-ThinLTO `.rcgu.o` ELF objects of `deps-wave-requests`, and Ubuntu `GCC 13.3.0` also emits zero `.llvm_addrsig` sections). Without `.llvm_addrsig`, `rust-lld 22.1.2 --icf=safe` conservatively treats every symbol as address-significant and produces **byte-for-byte identical output** to `--icf=none` (and default).
- **Why `-C llvm-args=-addrsig` + `--icf=safe` is excluded:** With `.llvm_addrsig` emitted, `--icf=safe` collapses direct-call-only duplicates (`2 -> 1`). Node `#115` preserves multiple pure byte-identical non-address-taken Rust FDE families (zero `.rela.dyn` `R_X86_64_RELATIVE` entries; verified with 1-bit corruption controls):
  - `rust_dup_102b` (4 identical 102 B FDEs: `0x24cda60`, `0x24cdbc0`, `0x4561f70`, `0x5800f40`),
  - `rust_dup_78b` (4 identical 78 B FDEs: `0x159fc50`, `0x25eab50`, `0x3d52310`, `0x57d0b20`),
  - `rust_dup_176b` (4 identical 176 B FDEs: `0x3c6d100`, `0x3c6d1b0`, `0x3c6d320`, `0x3c6d3d0`).
- **Settled linker folding state:** `--icf=all` and (`-C llvm-args=-addrsig` + `--icf=safe`) are **excluded**; `--icf=none` (default) and `--icf=safe` without `-addrsig` are **provably indistinguishable** because both produce identical bytes.

### 2. `#115` section-alignment provenance (input-driven, no linker flag)

| Output section | `#115` `sh_addralign` | Integrated `hl-node` | Input-section provenance |
| --- | ---: | ---: | --- |
| `.text` | **256** | 64 | `sha3-asm` (`keccak1600-x86_64.S` `.align 256`, raw-equal at `0x633a000`: 16 B `0xcc` pad `0x6339ff0..0x633a000` + 46 B NOP pad `0x633a4d2..0x633a500`) |
| `.rodata` | **128** | 64 | Rust `#[repr(align(128))]` static/const input section (verified via `rustc 1.95.0` control emitting `.rodata` `sh_addralign=128`) |
| `.data.rel.ro` | **32** | **32 (equal)** | GCC 13.3.0 x86-64 ABI 32 B alignment of static pointer tables `>= 32` B (e.g. jemalloc/RocksDB descriptors) |
| `.data` | **32** | **32 (equal)** | GCC 13.3.0 x86-64 ABI 32 B alignment of static arrays/structs `>= 32` B |
| `.bss` | **64** | 32 | `tikv-jemalloc-sys` `JEMALLOC_ALIGNED(CACHELINE)` (`64` B in `jemalloc.c:175`, `sz.c:5,72,88`; verified via GCC 13.3.0 `aligned(64)` control) |
| `.tbss` | **16** | **16 (equal)** | Vendored `librocksdb-sys` `rocksdb/util/random.cc` (`static thread_local std::aligned_storage<sizeof(Random)>::type`, freshly compiled -> `.tbss` `sh_addralign=16`) |

## Reproduce

```sh
p=research/work-items/RE-002-i11391-icf-safe-and-align-provenance
python3 -B "$p/replay.py"
```

Raw output is preserved in [offline.log](offline.log).
