# RE-002 / #11391: node #115 link layout and strip stage, rust-lld link test

- Component ID: `foundation` (build provenance; build plan fields `strip.stage` and the
  `link.*` rows).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `77f62e5459`.
- Claim status: observation (ELF header comparison of controlled links) and a scoped
  inference (symbols stripped by the linker, as Cargo `strip = "symbols"` does). No
  byte window, coverage or gate is added.
- Question (#11391 "Link test"): link one program with the bundled `rust-lld` and the
  inferred options, and compare section order, RELRO, build-id and hash style with #115.
- Answer: a Cargo build of the requests harness with the inferred profile and
  `strip = "symbols"` equals #115 in 16 of 22 compared link properties: program-header
  sequence and flags, RELRO extent, dynamic-tag sequence and flag values, GNU-only hash
  style, no RELR, 20-byte GNU build-id, absent `.symtab`/`.debug*`, section attributes
  and file tail layout. The differences are the place of `.gcc_except_table` relative to
  `.rodata`, input-dependent section alignments and the `.comment` list. Of four ways
  to strip, only the linker strip keeps every strip-sensitive property of #115.

## Reproduce

From the repository root, offline, rustc/cargo 1.95.0 (bundled `rust-lld`, linking
through `cc`), GNU binutils 2.42 `strip`, Ubuntu `llvm-strip` 18.1.3 and the sysroot
`rust-objcopy`:

```sh
p=research/work-items/RE-002-i11391-link-layout
bash $p/link_build.sh                                # work/i11391-link/{none,symbols,post}
OUT=$PWD/work/i11391-link2 bash $p/link_build.sh     # second, independent build
python3 -B $p/verify.py                              # both roots, link-layout.json, manifest
```

`link_build.sh` builds `RE-002-node115-deps-wave-requests` with thin LTO, 16 codegen
units, opt-level 3 and overflow checks, linked by rustc 1.95.0's default driver. Two
builds differ only in `CARGO_PROFILE_RELEASE_STRIP` (`none`, `symbols`). The unstripped
executable is then stripped with `strip --strip-all`, `llvm-strip --strip-all` and
`rust-objcopy --strip-all`. `link_compare.py` reads ELF headers, program headers,
`.dynamic`, the build-id note, `.comment` and `.shstrtab`. Nothing is executed.
The two build roots give the identical comparison, and their `strip = "symbols"`
executables are byte-identical.

## Results (`link-layout.json`)

Properties equal to #115 for the `cargo-strip-symbols` candidate:

| Property | #115 and candidate |
| --- | --- |
| ELF type | `ET_DYN`, `DF_1_PIE` |
| Program headers | 12, same order and flags: PHDR, INTERP, LOAD R, LOAD RX, LOAD RW (RELRO), LOAD RW, TLS, DYNAMIC, GNU_RELRO, GNU_EH_FRAME, GNU_STACK RW, NOTE |
| Sections per segment | same sets for every program header |
| RELRO | `.tdata .tbss .fini_array .init_array .data.rel.ro .dynamic .got .got.plt .relro_padding` |
| Dynamic tags | same sequence of tag types; `DT_FLAGS = 0x8` (BIND_NOW), `DT_FLAGS_1 = 0x8000001` (NOW, PIE) |
| Hash style | `DT_GNU_HASH` only, no `DT_HASH` |
| Relative relocations | `RELA` with `DT_RELACOUNT`; no `DT_RELR` |
| Build-id | GNU note, name size 4, 20-byte descriptor |
| Symbols and debug info | no `.symtab`, no `.debug*` |
| Section attributes | type, flags and `sh_entsize` of all 32 sections, including `.init_array` `sh_entsize = 0` |
| Section names | the same 32 names, not suffix-merged |
| File tail | `.comment` directly after the last allocated data, `.shstrtab` last, section headers at the next 8-byte boundary, nothing after them |

Differences from #115:

| Property | #115 | Candidate |
| --- | --- | --- |
| Order of two read-only sections | `.gcc_except_table`, `.rodata` | `.rodata`, `.gcc_except_table` |
| Section alignment | `.text` 256, `.rodata` 128, `.data.rel.ro`/`.data` 32, `.bss` 64, `.tbss` 16 | 16, 64, 8, 8, 8 |
| `.comment` | rustc, LLD, GCC, `clang version 22.1.0-rc2` | rustc, LLD, GCC |

Every other section keeps the #115 order. The `.shstrtab` digest differs only because
of the swapped pair. The clang stamp comes from compiler-builtins' `popcountdi2.o`
(`RE-001-i11391-r6w11-clang-stamp-origin`), which this harness does not pull in.
Output alignment is the maximum of the input sections, so it reflects the inputs
#115 links rather than a setting.

Strip stage:

| Candidate | Strip-sensitive properties that differ from #115 |
| --- | --- |
| Cargo `strip = "none"` | `.symtab`, `.strtab` and six `.debug*` sections present |
| Cargo `strip = "symbols"` | none |
| GNU `strip --strip-all` after the link | `.init_array` `sh_entsize` 0 becomes 8; `.shstrtab` is rebuilt with suffix merging |
| `llvm-strip --strip-all` after the link | `.comment` removed |
| `rust-objcopy --strip-all` after the link | `.comment` removed |

## Inference and limitations

- `strip.stage` is inferred as the linker: the symbols were removed when the image was
  linked, as Cargo `strip = "symbols"` (or `true`) does with rustc 1.95.0 on this host.
  GNU strip, llvm-strip and rust-objcopy with `--strip-all` each leave a mark that
  #115 lacks. Other post-link tools and option sets (for example `--strip-unneeded`,
  `eu-strip`) are not tested.
- The link options that rustc 1.95.0 passes by default reproduce the #115 hardening,
  RELRO, hash style, build-id size and dynamic tag order. No extra `-C link-arg` is
  needed for those properties. The build-id value cannot be compared, because it
  hashes the whole output.
- The `.gcc_except_table`/`.rodata` order is not explained. Without a linker script,
  rust-lld appears to keep same-rank output sections in the order their first input
  section is met, so the difference may reflect a different first object in the #115
  link. This is not tested here.
- The harness needs 2 shared libraries and #115 needs 7, and the harness is a far
  smaller program. This is a layout comparison, not a whole-image equivalence.

Next question: which input order or linker option puts `.gcc_except_table` before
`.rodata` with rust-lld 22.1.2?
