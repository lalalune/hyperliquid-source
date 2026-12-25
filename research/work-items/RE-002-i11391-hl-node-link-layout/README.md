# RE-002 / #11391 + #11358: Integrated `hl-node` Release Link Layout and `.gcc_except_table` Order Proof

- Component ID: `foundation` / `hl-node` (build provenance, link layout, strip stage, and integrated release profile).
- Issues: `#11391` (Settle the native libraries and build settings) and `#11358` (Integrated offline `hl-node` and Linux/amd64 Docker container).
- Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: **observation** (static ELF64 header, section, segment, dynamic table, `.gnu.version_r`, `.comment`, `.shstrtab`, and `rust-lld --Map` comparison of two independent offline release builds of `src/hl-node`). No byte-window, coverage, or whole-ELF equivalence claim is added; neither node `#115` nor `hl-node` is executed by `compare_hl_node.py`.

## Question resolved from `RE-002-i11391-link-layout`

`RE-002-i11391-link-layout` compared a small `requests` probe against `#115` (`16/22` fields equal) and left three layout differences plus one open question:
1. `alloc_section_order` (`.rodata` before `.gcc_except_table` in the probe vs `.gcc_except_table` before `.rodata` in `#115`) and the resulting `.shstrtab` digest difference,
2. `.comment` missing `clang version 22.1.0-rc2` (from `compiler-builtins`),
3. `DT_NEEDED` carrying only 2 shared libraries instead of `#115`'s 7.

## Result (`hl-node-link-layout.json`)

Setting `src/hl-node/Cargo.toml` `[profile.release]` to the `#115`-inferred release profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `panic = "unwind"`, `strip = "symbols"`) and building `hl-node` offline with `rustc +1.95.0` (`rust-lld 22.1.2`) on Ubuntu 24.04 x86-64 resolves all three gaps with **zero linker script and zero custom `-C link-arg`**:

| Property | Node `#115` | Integrated release `hl-node` | Status |
| --- | --- | --- | --- |
| `link_compare.py` fields equal | 22/22 | **19/22** | +3 over probe (`16/22`) |
| `alloc_section_order` (`.gcc_except_table` before `.rodata`) | `.gcc_except_table`, `.rodata` | `.gcc_except_table`, `.rodata` | **Equal** |
| `.shstrtab` SHA-256 | exact | exact | **Equal** (byte-for-byte identical) |
| `.comment` (4 entries) | `rustc 1.95.0`, `LLD 22.1.2`, `GCC 13.3.0`, `clang 22.1.0-rc2` | identical 4 entries | **Equal** |
| `SHF_TLS`-aware `PT_*` section-to-segment mapping (`readelf -W -l`) | 12 segments | identical 12/12 segments | **Equal** |
| `DT_NEEDED` shared-library set | 7 libraries | identical 7/7 libraries | **Equal set** (`libssl.so.3`, `libcrypto.so.3`, `libstdc++.so.6`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`) |
| `.gnu.version_r` (`verneed`) pairs | 53 | **50/53 overlap, 0 extra** | Subset (missing only `GLIBC_2.5`/`2.6`/`2.27`) |
| `.symtab` / `.debug*` | absent | absent (`strip = "symbols"`) | **Equal** (`21 MB` binary vs `27 MB` unstripped) |
| Double-build layout determinism | — | Two builds in fresh directories are byte-identical | **Verified** |

### `codegen-units` is not set (`code.json`)

The first version of this packet built `hl-node` with `codegen-units = 16`. `#115` was built without
the setting ([unset](../RE-002-i11391-unset-codegen-units/README.md),
[second set](../RE-002-i11391-unset-second-set/README.md)), and rustc does not treat the two alike:
only without it are small units joined. The line is now removed from `src/hl-node/Cargo.toml`, and
`compare_hl_node.py` fails if it returns. Two builds of the same tree (`d8dea0c282`) that
differ in this line only, compared by masked function bodies with `code.py`:

| `hl-node` build | Functions of `#115` | Bytes |
| --- | ---: | ---: |
| `codegen-units = 16` | 28,641 | 9,909,172 |
| not set | 28,666 | 9,911,696 |

39 functions (12,906 bytes) occur only in the second build, 14 (10,382 bytes) only in the first. None
of the 53 is first-party code. Most are `core` and `alloc` generics, whose bodies do not tell which crate
made them. Of the published crates, `getrandom`, `rust_decimal`, `serde_json` and `tracing-core` gain one
function each and `once_cell` loses two (`0x5baaef0`, `0x5baafe0`). So the effect on `hl-node` is
small, and this comparison alone would not decide the setting; the two packets above do. The link
layout is the same in both builds.

### Why `.gcc_except_table` precedes `.rodata` (`lld_map_proof`)

`rust-lld 22.1.2` assigns `.gcc_except_table` and `.rodata` the same `SHF_ALLOC` rank and emits same-rank output sections in first-encountered input-section order. The `rust-lld --Map` output recorded in `hl-node-link-layout.json` shows that the first ThinLTO codegen unit (`cgu.00.rcgu.o`) emits per-function `.gcc_except_table.*` LSDA sections before module-level `.rodata.*` constants. Because the integrated `hl-node` workspace has unwinding functions in `cgu.00`, `.gcc_except_table` is emitted before `.rodata` automatically, matching `#115`'s section header order and `.shstrtab` byte-for-byte without any linker script.

### Remaining differences from `#115`

1. **`section_align` (`3` sections):** input-dependent maximum alignment across linked objects (`.text` `256` vs `64`, `.rodata` `128` vs `64`, `.bss` `64` vs `32`; `#115` links additional AVX-512/SIMD crypto objects not yet wired into `hl-node`).
2. **`link_compare.py` `segment_sections` / `segment_section_sets` (`PT_TLS` VA-overlap quirk):** `link_compare.py:56` assigns every `SHF_ALLOC` section whose VA falls in `[p_va, p_va + p_memsz)` to every segment, without checking `SHF_TLS`. Because `.tbss` (`SHT_NOBITS`, `SHF_TLS`) shares its VA range with `.data.rel.ro`, `#115` (`0x660 B` `.tbss`) and `hl-node` (`0x4c0 B` `.tbss`) differ in that naive range check even though `readelf -W -l` and `segment_sections_tls_aware()` are **100% identical across all 12/12 segments**.
3. **`DT_NEEDED` order & `3` missing glibc version tags:** `#115` lists `libstdc++.so.6` before `libssl.so.3`/`libcrypto.so.3` (link-line order of `librocksdb-sys` vs `openssl-sys`) and references 3 older glibc versions (`GLIBC_2.5`, `GLIBC_2.6`, `GLIBC_2.27`) from crates not yet linked into `hl-node`.

## Reproduce

```sh
# 1. Offline verification of committed record, Cargo.toml profile, #115 ELF, and 9 fail-closed controls:
python3 -O -B research/work-items/RE-002-i11391-hl-node-link-layout/compare_hl_node.py --check-committed --self-test
python3 -O -B -m unittest -v tests/test_i11391_hl_node_link_layout.py

# 1b. #115 functions in two builds (first with codegen-units = 16 added to [profile.release]):
python3 -B research/work-items/RE-002-i11391-hl-node-link-layout/code.py set16=BUILD16 unset=BUILD

# 2. Full live reproduction from source (Ubuntu 24.04 x86-64, rustc +1.95.0, offline):
RUSTFLAGS="-C link-arg=-Wl,--Map=work/hl-node-b1.map" \
  cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
python3 -O -B research/work-items/RE-002-i11391-hl-node-link-layout/compare_hl_node.py \
  --bin src/hl-node/target/release/hl-node --map work/hl-node-b1.map --check-committed --self-test
```
