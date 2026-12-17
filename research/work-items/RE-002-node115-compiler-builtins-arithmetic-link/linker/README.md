# Native linker replay of the 3,047-byte arithmetic interval

Rust's bundled LLD 22.1.2 reproduces **3,047/3,047 bytes** of Linux x86-64 node #115 at linked ELF VA `[0x63efd70, 0x63f0957)`. Its output `.text` contains 2,900 bytes in 16 functions and **147 independently emitted alignment bytes** between them. The [full linked section](linked-text.bin) and the captured interval both hash to `ace2069f30dbbb1e6e1488b97c3cdf2b06bf8fa9d9a70cca241c3d4b40dd435d`. Node SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Link inputs

The verifier rebuilds the tuned compiler-builtins archive from the authenticated Rust 1.95.0 source distribution. For the 16 functions, it extracts the real object members with GNU ar and checks the original input section name, source-body SHA-256, FUNC extent and all original ELF relocations against the [arithmetic comparison](../comparison.json). Every selected input section has `sh_addralign=16`.

Fourteen source data symbol table entries refer to constants or mutable storage whose placement the larger node link supplies. In scratch copies of the compiled objects, the verifier binds those data symbols to their previously measured target addresses by setting `st_shndx=SHN_ABS` and `st_value`. The complete source numeric constants are checked against the captured bytes at those locations. The FMA cache and dispatch slot are checked as four- and eight-byte source definitions, with the captured slot initializer bound. The verifier checks every executable input section, every RELA section and every section header against its original member. These inputs preserve the unrelocated function code, instruction relocations and section alignment for LLD.

The linker script supplies the observed function order and the single output base `0x63efd70`. LLD places the input sections, resolves all code operands (including inter-function calls), and fills its alignment gaps using its normal ELF x86-64 behavior. The successful script has neither per-function addresses nor any ALIGN, SUBALIGN or FILL directive. The retained linked bytes are from the new ELF's `.text` section. None come from copied captured text or an earlier placed byte fixture. The result conditions equivalence on the observed section order, output base and external data placements.

## Controls and replay

Swapping the first two function sections preserves output size at 3,047 bytes but only 2,735 positions match. The wrong-order output SHA-256 is `1f43a0a0ea7005097f6f617160ab981898fb50ec99c88c30dd37e2d050f8cbb1`. A separate control keeps the original order and sets `SUBALIGN(1)` to override the input alignments. It produces a 2,900-byte section with all 147 alignment bytes removed.

[The linker report](report.json) gives the complete compiler and linker argument arrays, input order, symbol bindings, each emitted function address, every gap byte, control outcomes and linker binary digest. The explicit linker flags are GNU ELF flavor, `-m elf_x86_64 -static --build-id=none --gc-sections --entry=__umodti3` and the recorded linker script. The compiler, source hash, licenses and earlier function-by-function comparison are documented in the [parent packet](../README.md). Rust 1.95.0, GNU nm/ar, Python 3.12+, Capstone 5 and the pinned rust-src archive are required.

```sh
packet=research/work-items/RE-002-node115-compiler-builtins-arithmetic-link/linker
scratch=work/public-rust-dependency-recovery/sysroot
python3 -B "$packet/link.py" "$scratch/rust-src-1.95.0.tar.xz" > "$scratch/linked-replay.json"
cmp "$packet/report.json" "$scratch/linked-replay.json"
```

Pass `--emit-text PATH` to emit a fresh copy of the complete linked interval. Only the source compiler, linker and static file tools execute. The captured node and the output ELF are never run.
