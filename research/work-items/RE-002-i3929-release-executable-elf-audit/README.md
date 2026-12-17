# RE-002 · Node #115 Integrated Executable Build & Full ELF Comparison Audit

Issue #3929 (Node #115 acceptance audit — Release Requirements #3, #4, and #6: public/system library bindings, data/executable ELF integration, and offline source-built Linux x86-64 `src/hl-node` executable verification).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Also resolves the follow-up question recorded in [RE-002-node115-load-segment-tls-layout](../RE-002-node115-load-segment-tls-layout/README.md) by binding `PT_DYNAMIC` (`DT_NEEDED`, `DT_FLAGS`, `DT_FLAGS_1`, `DT_RELR`, `.gnu.version_r` `VERNEED`) to target #115's shared-library identity and comparing every loadable section against the offline-built `src/hl-node` release binary.

## Bounded question and result

1. Does `src/hl-node` compile and execute offline from pinned local locks with Rust 1.95.0 (`59807616e`), and how do its ELF64 loadable segments, dynamic-loader policy, shared-library bindings, toolchain stamps, `.rela.dyn` relocations, TLS block, and `.eh_frame_hdr` unwind tables compare against authenticated target `artifacts/node/115/hl-node`?
2. What exact dynamic-linking, native-library, data, relocation, and unwind integration gaps remain between the reconstructed `hl-node` binary and target #115?

### Offline build & test receipt (`src/hl-node`)

- Command: `cargo build --manifest-path src/hl-node/Cargo.toml --offline --locked --release` -> **exit 0** in 36 s with an empty `CARGO_HOME` (Rust 1.95.0 `59807616e 2026-04-14`, `LLD 22.1.2`, 369 locked packages), measured on 2026-12-17 at commit `f6cb654a5`.
- Offline CLI receipt: `hl-node --version` -> `hl-node 28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false` (exit 0).
- Offline release tests (`cargo test --manifest-path src/hl-node/Cargo.toml --offline --locked --release --no-fail-fast`): 40 test binaries, **157** tests passed, none failed or ignored.
- The size of the executable says nothing about matching code. [Few of its first-party functions occur in #115](../RE-002-node115-integrated-node-linked-bodies/README.md): 19 of 1,451 outside address operands.

### Toolchain, dynamic-loader policy, and `DT_NEEDED` / `VERNEED` comparison

| Dimension | Target `hl-node` #115 | Rebuilt `src/hl-node` (release) | Match / gap |
| --- | --- | --- | --- |
| Rust compiler stamp (`.comment`) | `rustc version 1.95.0 (59807616e 2026-04-14)` | `rustc version 1.95.0 (59807616e 2026-04-14)` | **Exact match** |
| Linker stamp (`.comment`) | `Linker: LLD 22.1.2 (... 1cb4e383...)` | `Linker: LLD 22.1.2 (... 1cb4e383...)` | **Exact match** |
| C/C++ stamps (`.comment`) | `GCC Ubuntu 13.3.0`, `clang version 22.1.0-rc2` | `GCC Ubuntu 13.3.0-6ubuntu2~24.04.1` | GCC matches; **gap**: no clang-built C/C++ code |
| Loader policy (`PIE`, `BIND_NOW`, `RELRO`, `NX stack`, no `DT_RELR`, `PLTREL=RELA`) | All 6 enabled | All 6 enabled | **6 / 6 exact match** |
| `DT_NEEDED` shared libraries | **7** (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`) | **3** (`libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`) | **3 matched / 4 missing** (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libm.so.6`) |
| `.gnu.version_r` (`VERNEED`) | **7** libs / **53** versions (`GLIBC_2.39`, `GLIBCXX_3.4.30`, `CXXABI_1.3.11`, `OPENSSL_3.0.0`, `GCC_4.2.0`) | **3** libs | Exact Ubuntu 24.04 runtime ABI floor captured |
| `.dynsym` entries | **510** (508 undefined, 1 defined) | **107** (106 undefined, 0 defined) | Gap: 402 dynamic imports |
| `.init_array` constructors | **168** entries (1,344 B) | **2** entries (16 B) | Gap: 166 global constructors (C++/RocksDB + Rust) |
| `.eh_frame_hdr` FDE count | **135,313** (enc `0x1b`/`0x03`/`0x3b`) | **5,661** (enc `0x1b`/`0x03`/`0x3b`) | Same encodings; gap **129,652** FDEs |
| `.rela.dyn` `R_X86_64_RELATIVE` | **59,534** (+924 `R_X86_64_64`, +263 `GLOB_DAT`, +2 `TPOFF64`) | **5,292** (+103 `GLOB_DAT`) | Gap: **54,242** `RELATIVE` + 924 `R_X86_64_64` |
| `.rela.plt` `R_X86_64_JUMP_SLOT` | **278** | **4** | Gap: 274 PLT slots |

### Complete allocated section byte-gap table

| Section | Target #115 (bytes) | Rebuilt `hl-node` (bytes) | Gap (bytes) | Rebuilt % of target |
| --- | ---: | ---: | ---: | ---: |
| `.text` | 83,719,936 | 3,582,103 | 80,137,833 | 4.2787% |
| `.eh_frame` | 7,803,772 | 343,168 | 7,460,604 | 4.3975% |
| `.rodata` | 7,792,192 | 1,327,616 | 6,464,576 | 17.0378% |
| `.gcc_except_table` | 2,900,276 | 170,848 | 2,729,428 | 5.8907% |
| `.bss` | 2,263,780 | 272 | 2,263,508 | 0.0120% |
| `.rela.dyn` | 1,457,352 | 129,480 | 1,327,872 | 8.8846% |
| `.eh_frame_hdr` | 1,082,516 | 45,300 | 1,037,216 | 4.1847% |
| `.data.rel.ro` | 964,136 | 85,656 | 878,480 | 8.8842% |
| `.data` | 66,536 | 2,808 | 63,728 | 4.2203% |
| `.got` | 60,672 | 11,536 | 49,136 | 19.0137% |
| `.rela.plt` | 6,672 | 96 | 6,576 | 1.4388% |
| `.tdata` | 2,848 | 72 | 2,776 | 2.5281% |
| `.got.plt` | 2,248 | 56 | 2,192 | 2.4911% |
| `.tbss` | 1,632 | 88 | 1,544 | 5.3922% |
| `.init_array` | 1,344 | 16 | 1,328 | 1.1905% |
| `.fini_array` | 8 | 8 | 0 | 100.0000% |

### Target #115 `R_X86_64_RELATIVE` relocation landing-section partition (59,534 / 59,534 = 100%)

Skipping `SHF_TLS` `NOBITS` `.tbss` (which shares VAs with `.fini_array`/`.init_array`/`.data.rel.ro`), every `R_X86_64_RELATIVE` entry resolves cleanly inside allocated `PT_LOAD` sections (`0 <outside>`):

- **`r_offset` (relocated slot locations):** `.data.rel.ro` = **51,345**, `.got` = **7,319**, `.data` = **701**, `.init_array` = **168**, `.fini_array` = **1** (sum = **59,534**).
- **`r_addend` (relocated pointer targets):** `.text` = **35,382**, `.rodata` = **20,407**, `.data.rel.ro` = **2,795**, `.data` = **927**, `.bss` = **23** (sum = **59,534**).

## Controls and limits

1. Pure-Python ELF64 parser ([elf_audit.py](elf_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing or copying the captured binary.
2. **Negative & corruption controls** (`elf_audit.py --self-test` and `tests/test_audit_i8595_executable_elf_115.py`): rejects missing `DT_NEEDED` (`libssl.so.3`), missing `BIND_NOW`, executable `PT_GNU_STACK`, altered `.gnu.version_r` `GLIBC_2.39` floor, corrupted `R_X86_64_RELATIVE` count, and altered `.eh_frame_hdr` FDE count (6/6 fail closed).
3. **Limits:** This packet proves offline buildability of `src/hl-node` and quantifies exact whole-ELF section, dynamic-linking, relocation, and unwind gaps against target #115. It does **not** claim binary equivalence, component identity closure, or live network/validator readiness.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-executable-elf-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/elf_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_executable_elf_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
