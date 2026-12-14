# RE-002 · Node #115 Integrated Executable Build & Full ELF Comparison Audit

Issue #3929 (Node #115 acceptance audit — Release Requirements #3, #4, and #6: public/system library bindings, data/executable ELF integration, and offline source-built Linux x86-64 `src/hl-node` executable verification).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Also resolves the follow-up question recorded in [RE-002-node115-load-segment-tls-layout](../RE-002-node115-load-segment-tls-layout/README.md) by binding `PT_DYNAMIC` (`DT_NEEDED`, `DT_FLAGS`, `DT_FLAGS_1`, `DT_RELR`, `.gnu.version_r` `VERNEED`) to target #115's shared-library identity and comparing every loadable section against the offline-built `src/hl-node` release binary.

## Bounded question and result

1. Does `src/hl-node` compile and execute offline from pinned local locks with Rust 1.95.0 (`59807616e`), and how do its ELF64 loadable segments, dynamic-loader policy, shared-library bindings, toolchain stamps, `.rela.dyn` relocations, TLS block, and `.eh_frame_hdr` unwind tables compare against authenticated target `artifacts/node/115/hl-node`?
2. What exact dynamic-linking, native-library, data, relocation, and unwind integration gaps remain between the reconstructed `hl-node` binary and target #115?

### Offline build & test receipt (`src/hl-node`)

- Command: `cargo build --manifest-path src/hl-node/Cargo.toml --offline --locked --release` -> **exit 0** in 1m 03s (Rust 1.95.0 `59807616e 2026-04-14`, `LLD 22.1.2`, 274 locked offline packages).
- Offline CLI receipt: `hl-node --version` -> `hl-node 28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false` (exit 0).
- Offline release tests (`cargo test --manifest-path src/hl-node/Cargo.toml --offline --locked --release`): all 16 test binaries compiled and ran offline; **52/52** tests pass (51/52 on initial full run + `1/1` pass in 3.05s on isolated rerun of `e2e_node_runtime::loopback_reconnect_preserves_caught_up_and_newer_state`, which hit a reply-timeout flake under heavy parallel host load during the first pass — preserved honestly here).

### Toolchain, dynamic-loader policy, and `DT_NEEDED` / `VERNEED` comparison

| Dimension | Target `hl-node` #115 | Rebuilt `src/hl-node` (release) | Match / gap |
| --- | --- | --- | --- |
| Rust compiler stamp (`.comment`) | `rustc version 1.95.0 (59807616e 2026-04-14)` | `rustc version 1.95.0 (59807616e 2026-04-14)` | **Exact match** |
| Linker stamp (`.comment`) | `Linker: LLD 22.1.2 (... 1cb4e383...)` | `Linker: LLD 22.1.2 (... 1cb4e383...)` | **Exact match** |
| C/C++ stamps (`.comment`) | `GCC Ubuntu 13.3.0`, `clang version 22.1.0-rc2` | Host `GCC 16.2.1` (no clang) | **Gap** (Ubuntu 24.04 CRT + C/C++ deps) |
| Loader policy (`PIE`, `BIND_NOW`, `RELRO`, `NX stack`, no `DT_RELR`, `PLTREL=RELA`) | All 6 enabled | All 6 enabled | **6 / 6 exact match** |
| `DT_NEEDED` shared libraries | **7** (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`) | **3** (`libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`) | **3 matched / 4 missing** (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libm.so.6`) |
| `.gnu.version_r` (`VERNEED`) | **7** libs / **53** versions (`GLIBC_2.39`, `GLIBCXX_3.4.30`, `CXXABI_1.3.11`, `OPENSSL_3.0.0`, `GCC_4.2.0`) | **3** libs | Exact Ubuntu 24.04 runtime ABI floor captured |
| `.dynsym` entries | **510** (508 undefined, 1 defined) | **75** (74 undefined, 0 defined) | Gap: 434 dynamic imports |
| `.init_array` constructors | **168** entries (1,344 B) | **2** entries (16 B) | Gap: 166 global constructors (C++/RocksDB + Rust) |
| `.eh_frame_hdr` FDE count | **135,313** (enc `0x1b`/`0x03`/`0x3b`) | **1,420** (enc `0x1b`/`0x03`/`0x3b`) | Same encodings; gap **133,893** FDEs |
| `.rela.dyn` `R_X86_64_RELATIVE` | **59,534** (+924 `R_X86_64_64`, +263 `GLOB_DAT`, +2 `TPOFF64`) | **1,385** (+72 `GLOB_DAT`) | Gap: **58,149** `RELATIVE` + 924 `R_X86_64_64` |
| `.rela.plt` `R_X86_64_JUMP_SLOT` | **278** | **1** | Gap: 277 PLT slots |

### Complete allocated section byte-gap table

| Section | Target #115 (bytes) | Rebuilt `hl-node` (bytes) | Gap (bytes) | Rebuilt % of target |
| --- | ---: | ---: | ---: | ---: |
| `.text` | 83,719,936 | 625,683 | 83,094,253 | 0.7474% |
| `.eh_frame` | 7,803,772 | 66,952 | 7,736,820 | 0.8579% |
| `.rodata` | 7,792,192 | 77,176 | 7,715,016 | 0.9904% |
| `.gcc_except_table` | 2,900,276 | 83,632 | 2,816,644 | 2.8836% |
| `.bss` | 2,263,780 | 256 | 2,263,524 | 0.0113% |
| `.rela.dyn` | 1,457,352 | 34,968 | 1,422,384 | 2.3994% |
| `.eh_frame_hdr` | 1,082,516 | 11,372 | 1,071,144 | 1.0505% |
| `.data.rel.ro` | 964,136 | 20,040 | 944,096 | 2.0785% |
| `.data` | 66,536 | 2,512 | 64,024 | 3.7754% |
| `.got` | 60,672 | 3,800 | 56,872 | 6.2632% |
| `.rela.plt` | 6,672 | 24 | 6,648 | 0.3597% |
| `.tdata` | 2,848 | 32 | 2,816 | 1.1236% |
| `.got.plt` | 2,248 | 32 | 2,216 | 1.4235% |
| `.tbss` | 1,632 | 48 | 1,584 | 2.9412% |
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
