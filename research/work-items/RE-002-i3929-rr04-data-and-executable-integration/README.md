# RE-002-i3929-rr04-data-and-executable-integration

Unified binary-grounded `RR-04` (*Data and executable integration*, `docs/SCOPE.md` Row 4) audit for GitHub Issue `#3929` targeting Linux x86-64 `hl-node #115`.

- **Target artifact:** `artifacts/node/115/hl-node` (105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, never executed)
- **Status:** `open` (honest — static ELF ground truth, initialization, relocation, vtable, unwind, and toolchain alignment are audited; whole-binary executable integration remains open until remaining unmatched `.text`/`.data.rel.ro` FDEs and `4/7` `DT_NEEDED` native libraries are linked into `src/hl-node`).

## 1. 100% Global Initialization & Termination Closure (`.init_array` & `.fini_array`)

| Section | Entries | Accounted | Breakdown |
| --- | ---: | ---: | --- |
| `.init_array` (`0x63f36c8`, `1,344 B`) | `168` | **`168/168 (100.0%)`** | `167` byte-matched `native-libraries` static ctors, including GCC CRT `frame_dummy`, + `1` byte-matched `rust-std` (`ARGV_INIT_ARRAY`) |
| `.fini_array` (`0x63f36c0`, `8 B`) | `1` | **`1/1 (100.0%)`** | GCC CRT `__do_global_dtors_aux` (`0x14193a0`) |

Current-main attribution note: registered window `node115-crt-14193e0` now owns the exact 9-byte `frame_dummy` body at `0x14193e0` under `native-libraries` (`RE-002-node115-crt-object-windows/records.json`). The live audit therefore counts it in `native-libraries` and leaves `init_array_crt_entries` empty. This is an ownership-attribution refresh, not a target or source code mismatch; all `168/168` initializers remain accounted for.

## 2. 99.87% Semantic `.data.rel.ro` Dynamic Relocation Closure (`52,198 / 52,267`)

Extending `RE-002-i3929-release-relro-str-and-rtti-closure` (`93.13%`), live pure-Python ELF parsing of `.rela.dyn` + `.data.rel.ro` (`964,136 B`) classifies **`52,198 / 52,267` (`99.868%`)** of all dynamic relocations:

- **`.text` FDE pointers:** `28,236 / 28,236` exact `.eh_frame` FDE starts (`0` mid-FDE, `0` outside-FDE; `13,973` unique FDEs).
- **`.data` pointers (`571 / 571 = 100.0%`):** Every single `.data.rel.ro -> .data` relocation is paired at `+8` with a `.data.rel.ro` Rust trait vtable pointer (`&'static dyn Trait` singletons such as `tracing::callsite::DefaultCallsite`; `0` unpaired `.data` pointers).
- **`.rodata` pointers (`20,328 / 20,328 = 100.0%`):** Rust panic `Location` records, Rust `&str` `(ptr, len)` fat slices, LLVM split-table `&'static str` pointer arrays (`1,106`, e.g., `IntErrorKind` & `EthereumHardfork`), C NUL-terminated strings (`801`), and binary constant tables (`435`).
- **`.data.rel.ro` self-pointers (`2,210`):** `813` C++ RTTI descriptors + `776` Rust trait vtables / fn-ptr tables + `552` `.rodata` slice/string tables + `69` (`0.132%`) remaining static struct pointers.
- **`R_X86_64_64` external symbols (`922 / 922 = 100.0%`):** C++ ABI / RTTI vtables & `__cxa_pure_virtual`.

## 3. Live Refreshed `.eh_frame` 3-CIE Unwind & `.data.rel.ro` Vtable Coverage

- **`.data.rel.ro` unique `.text` FDEs matched:** **`11,176 / 13,973 (79.98%)`** (`3,346` first-party; up from `8,495 / 13,973` = `60.8%` in the prior snapshot).
- **CIE `0x0` (Rust no-LSDA):** `69,511 / 82,631` FDEs (`74.29%` bytes; up from `59.36%`).
- **CIE `0x39672c` (Rust `rust_eh_personality` LSDA):** `29,765 / 48,005` FDEs (`52.79%` bytes; up from `20.18%`).
- **CIE `0x730230` (C++ `__gxx_personality_v0`):** **`4,677 / 4,677` FDEs (`100.00%` bytes)**.

## 4. Toolchain & ABI Alignment (`.comment`)

All 4 `#115` `.comment` stamps verified directly from the binary:
- `rustc version 1.95.0 (59807616e 2026-04-14)` -> matched by `rust-toolchain.toml` (`1.95.0`) and `src/hl-node/Dockerfile` (`rust:1.95.0-bookworm@sha256:...`).
- `Linker: LLD 22.1.2` -> matched by Rust 1.95.0 bundled LLD.
- `GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` -> matched by `ubuntu:24.04@sha256:...` runtime.
- `clang version 22.1.0-rc2` -> LLVM 22 `-sys` compilation.

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-rr04-data-and-executable-integration/audit.py
python3 -m unittest -v tests/test_rr04_data_and_executable_integration_115.py
```
