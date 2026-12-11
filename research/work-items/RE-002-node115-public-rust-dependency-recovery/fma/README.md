# Fused multiply-add dispatch and CPU feature loading

The 256-CGU, full-debug source build below reproduces all seven FMA functions (1,678/1,678 bytes) from a single compiler invocation. Six complete functions from the official Rust 1.95.0 source build account for 581 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Three unrelocated bodies are raw-equal. All six match byte for byte after placing the compiled bodies and resolving their nine PC32/PLT32 relocations. No normalization masks are used.

| Compiled function | Target ELF VA | Raw equality | Placed equality |
| --- | --- | ---: | ---: |
| FMA entry | `0x63f0210` | 14/17 | 17/17 |
| FMA3 instruction entry | `0x63f0680` | 6/6 | 6/6 |
| FMA4 instruction entry | `0x63f0690` | 7/7 | 7/7 |
| FMA initializer | `0x63f06a0` | 91/113 | 113/113 |
| `core::arch::_xgetbv` helper | `0x63f0720` | 13/13 | 13/13 |
| x86 feature loader | `0x63f0730` | 421/425 | 425/425 |
| **Total** | | **552/581** | **581/581** |

The two hardware arithmetic entries and the loader's XGETBV helper were previously unregistered. Each compiled ELF FUNC matches a complete target FDE, including the two short hardware bodies. Their callers establish which feature path reaches each entry. The three other bodies were identified previously using published objects. The earlier [dispatch analysis](../../RE-002-node115-libm-fma-dispatch/README.md) provides independent target addresses for the functions, target-initialized function slot and zero-filled cache. The single `R_X86_64_PLT32` in the rebuilt loader names the XGETBV helper. Its machine displacement resolves directly to the 13-byte target body at `0x63f0720`.

The [comparison record](comparison.json) retains raw source bytes, source and placed hashes, address placements, symbol identities and every operand relocation. Placements and data-slot coordinates are inputs to this scoped link. Each mask-free comparison rejected an opcode corruption, and functions with relocations additionally rejected a misplaced base. [The compiled and placed output](placed.bin) concatenates the six source bodies in the order above. The compiler-builtins and libm [license](../../RE-002-node115-compiler-runtime-source-cohort/compiler-builtins-LICENSE.txt) and [bundled notices](../../RE-002-node115-compiler-runtime-source-cohort/libm-LICENSE.txt) apply. The core helper retains the [Rust license](../../RE-002-node115-compiler-runtime-source-cohort/rust-LICENSE-MIT) and [copyright notice](../../RE-002-node115-compiler-runtime-source-cohort/rust-COPYRIGHT).

The software fallback at `0x63f0230..0x63f0679` has a 1,097-byte target extent. The selected source build produces 1,110 bytes. Another exploratory 256-codegen-unit build with frame pointers forced at every function produced 1,097 bytes with a different function prologue and 1,003 mismatches outside its source relocation fields. These negative results are retained as build controls. The separately reproduced fallback below uses the same unmodified release sources.

## Reproduce offline

Use Python 3.12+, Capstone 5, Rust 1.95.0 and the [official Rust source archive](https://static.rust-lang.org/dist/rust-src-1.95.0.tar.xz) with SHA-256 `67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363`. Run from the repository root.

```sh
packet=research/work-items/RE-002-node115-public-rust-dependency-recovery/fma
scratch=work/public-rust-dependency-recovery/sysroot
python3 -B "$packet/compare.py" "$scratch/rust-src-1.95.0.tar.xz" > "$scratch/replay.json"
cmp "$scratch/replay.json" "$packet/comparison.json"
```

The script extracts the unmodified compiler-builtins sources and builds them with release optimization and one codegen unit. It sets `RUSTC_BOOTSTRAP=1` for sysroot compiler features and `-Cforce-frame-pointers=non-leaf`. Complete flags and compiler commit are in the recorded command. Two independent extractions and builds on Linux x86-64 produced identical reports. The target node, CPU feature probes and arithmetic functions are never invoked.

## Software fallback

A second release-source build reproduces the full 1,097-byte FMA software fallback at `0x63f0230`. The release compiler object's LLVM metadata specifies full debug information and non-leaf frame pointers. Using `-Cdebuginfo=2`, 256 codegen units and non-leaf frame pointers produces raw source-body SHA-256 `4039abc55abf23dc830fd61cbccddafaeccbb4d60b73cd7f60162cd1946a260d`, also found in the published runtime. Raw equality is 1,049/1,097 bytes. All 48 remaining bytes are the twelve source PC32 operands. The complete signed displacements reconstructed from six verified constant locations reproduce **1,097/1,097 placed bytes**. The six data entries are four binary64 values and two 16-byte vector constants, 64 distinct addressed bytes in total.

[The fallback report](fallback.json) records the entire unlinked body, every ELF relocation and the contents and target addresses of all six data symbols. The constant addresses are measured placements in this ELF. Some constants recur in `.rodata`, so content alone cannot recover their placement. The verifier checks the entire constant at each chosen address before computing any displacement, then compares against target text. The [generated placed bytes](fallback.bin) are computed entirely from the source object, six placements and the function VA. Wrong-constant relocation and opcode-corruption controls are included.

The six dispatch and feature bodies and the software fallback together cover **1,601/1,678 raw bytes and 1,678/1,678 placed bytes** over seven distinct FDEs under the two stated build profiles. The published source archives, compiler inputs and known placements establish this bounded result. No full compiler-builtins build provenance or whole-ELF identity follows. The cohort replay below tests one profile against the entire family.

```sh
packet=research/work-items/RE-002-node115-public-rust-dependency-recovery/fma
scratch=work/public-rust-dependency-recovery/sysroot
python3 -B "$packet/fallback.py" "$scratch/rust-src-1.95.0.tar.xz" > "$scratch/fallback-replay.json"
cmp "$scratch/fallback-replay.json" "$packet/fallback.json"
```

## One build for all seven functions

[The cohort replay](cohort.json) rebuilds the unmodified compiler-builtins crate once using the 256-CGU, full-debug fallback command. The seven definitions in three object members reproduce every byte in both `placed.bin` and `fallback.bin`. It binds the four-byte CPU feature cache to a zero-initialized source definition, checks the eight-byte source function slot's initializer relocation against the target dynamic relocation, and resolves every inter-object symbol used by the seven functions. The number suffix LLVM adds to a promoted symbol is local to the build; the named source definition and actual referring symbol must match inside that archive.

```sh
packet=research/work-items/RE-002-node115-public-rust-dependency-recovery/fma
scratch=work/public-rust-dependency-recovery/sysroot
python3 -B "$packet/cohort.py" "$scratch/rust-src-1.95.0.tar.xz" > "$scratch/cohort-replay.json"
cmp "$scratch/cohort-replay.json" "$packet/cohort.json"
```

The source object code accounts for 1,601/1,678 raw positions, three fully equal bodies and four that require relocation. Placing them gives seven complete, equal bodies with no masked bytes. Original global link layout and code outside this FMA family remain open.
