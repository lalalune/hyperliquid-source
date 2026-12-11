# RE-002 · node #115 compiler-builtins arithmetic

One compilation of the official Rust 1.95.0 sources reproduces all nine remaining compiler-builtins arithmetic windows and the seven FMA-family windows together. The nine additional functions account for **1,222/1,222 placed bytes** on Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The foundation component owns the research allocation.

| Compiled symbol | ELF VA | Raw object equality | Placed equality |
| --- | --- | ---: | ---: |
| `__umodti3` | `0x63efd70` | 197/197 | 197/197 |
| `libm_math::round::round` | `0x63efe40` | 105/113 | 113/113 |
| `__udivti3` | `0x63efec0` | 190/190 | 190/190 |
| `libm_math::trunc::trunc` | `0x63eff80` | 85/85 | 85/85 |
| `libm_math::floor::floor` | `0x63effe0` | 144/148 | 148/148 |
| `__powidf2` | `0x63f0080` | 62/70 | 70/70 |
| `__floatuntidf` | `0x63f00d0` | 132/132 | 132/132 |
| `__floattidf` | `0x63f0160` | 168/168 | 168/168 |
| `libm_math::ceil::ceil` | `0x63f08e0` | 111/119 | 119/119 |
| **Nine functions** | | **1,194/1,222** | **1,222/1,222** |

The source ELF `STT_FUNC` sizes independently match the captured `.eh_frame` extents. Five raw objects match complete target bodies. The other four contain seven `R_X86_64_PC32` fields whose named symbols reference five distinct mergeable constants. The verifier compares each full 8- or 16-byte source entry with the constant at its measured target address before applying the signed displacement. The [earlier rounding study](../RE-002-node115-rounding-source/README.md) measured those constant placements. The [earlier powidf2 and runtime study](../RE-002-node115-compiler-runtime-source-cohort/README.md) measured the two references to binary64 one. All 28 differing bytes are reproduced by link calculation. No normalization mask is used.

## Denominators

The [baseline registry](https://github.com/lalalune/hyperliquid-source/blob/043140db1f03cf49f10d462436a5f385ad28abb3/research/byte-windows.json) contained 13 compiler-builtins windows. These nine plus four previously registered FMA-family functions cover **2,874/2,874 placed bytes** over those 13 windows. All 13 are included, with 2,769 raw-equal bytes. The FMA reconstruction adds two hardware arithmetic functions and one `core::arch::_xgetbv` helper instantiated by compiler-builtins. Including those three gives **16/16 contiguous FDEs** and **2,795/2,900 raw-equal bytes**, all **2,900/2,900 equal after placement**. The harness verifies every function with one 256-CGU compiler invocation. [The FMA packet](../RE-002-node115-public-rust-dependency-recovery/fma/README.md) independently checks cross-object data and dispatch initialization.

The full ELF VA interval is `[0x63efd70, 0x63f0957)`, 3,047 bytes. Its 16 FDEs account for 2,900 bytes. The remaining 147 bytes are `0xcc` inter-function alignment fill and are excluded from function totals. A [native LLD replay](linker/README.md) independently emits the complete 3,047-byte interval, including all 147 alignment bytes. The captured node may contain additional inlined or unattributed compiler-builtins code elsewhere. The whole-crate and whole-node denominators remain open.

## Reproduce

Use Linux x86-64, Python 3.12+, GNU nm/ar, Capstone 5 and the Rust 1.95.0 toolchain at commit `59807616e1fa2540724bfbac14d7976d7e4a3860`. The build checks [the official Rust source archive](https://static.rust-lang.org/dist/rust-src-1.95.0.tar.xz) against SHA-256 `67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363`. It uses full debug information, release optimization, 256 codegen units and non-leaf frame pointers. Exact arguments and versions are in [the comparison record](comparison.json).

```sh
packet=research/work-items/RE-002-node115-compiler-builtins-arithmetic-link
scratch=work/public-rust-dependency-recovery/sysroot
python3 -B "$packet/verify.py" "$scratch/rust-src-1.95.0.tar.xz" > "$scratch/arithmetic-replay.json"
cmp "$scratch/arithmetic-replay.json" "$packet/comparison.json"
```

[The packed output](arithmetic.bin) contains the nine placed source bodies in ascending target VA order. Pass `--emit-arithmetic PATH` to write a fresh copy. The seven previously recorded FMA outputs stay in their own packet. Each comparison checks the whole body and rejects an altered instruction. Every function with link fields rejects a changed displacement. Verification reads the capture as an ELF file. It does not run the node or the compiled functions.

The compiler-builtins [license](../RE-002-node115-compiler-runtime-source-cohort/compiler-builtins-LICENSE.txt), [libm notices](../RE-002-node115-compiler-runtime-source-cohort/libm-LICENSE.txt), [Rust license](../RE-002-node115-compiler-runtime-source-cohort/rust-LICENSE-MIT) and [Rust copyright](../RE-002-node115-compiler-runtime-source-cohort/rust-COPYRIGHT) apply to the source-built bodies. One remaining question is whether callers elsewhere in the ELF inline any of these routines with distinguishable compiler-builtins provenance.
