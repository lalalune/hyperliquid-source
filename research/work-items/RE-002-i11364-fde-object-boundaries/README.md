# RE-002 #11364 / #11362 · All 457 end-of-object-padded `.eh_frame` FDEs as input-object boundaries

- **Component ID**: unwind records & build provenance across components (issue #11364, supporting #11362 CGU/object boundary mapping)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) and `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` on x86-64 Ubuntu 24.04
- **Claim status**: observation (all 457 marked FDEs, their CIEs, CFA lengths, trailing `DW_CFA_nop` counts, `.eh_frame`/`.text` ordering, `.eh_frame_hdr` byte-for-byte derivation, 457 partitioned `.text` spans, and both compiler padding checks); scoped inference (each marked FDE terminates an input object, so 457 is a lower bound on input objects contributing FDEs; unmarked objects whose last FDE already ends on an 8-byte boundary share a span with the following object)
- **Static only**: the captured #115 binary is parsed, never executed. No byte window or acceptance gate changes.

## Question

Issue #11364 asks to use the 457 `.eh_frame` FDE records with four extra trailing `DW_CFA_nop` end-of-object padding bytes as input-object / codegen-unit border evidence (supporting #11362). Which 457 FDEs carry this mark in node #115, does the padding rule hold for both LLVM (rustc 1.95.0) and GCC/GNU `as` (13.3.0), and how do those 457 borders partition `.text`?

## Result

### 1. Compiler padding rule (`compiler_rule.json`)

Both compilers used in node #115 emit 4-byte-aligned FDEs and round only the final FDE of an input `.o` object to 8 bytes with four extra `DW_CFA_nop` bytes whenever its unpadded end is `4 mod 8`:

| Compiler / sample | Objects | FDEs | Final FDE padded (+4 nops) | Non-final FDE padded |
| --- | ---: | ---: | ---: | ---: |
| `rustc 1.95.0` sysroot `*.rlib` (LLVM 22.1.2) | 326 | 3,595 | 215 | **0** |
| `gcc`/`g++ 13.3.0-6ubuntu2~24.04.1` (`-O2 -fPIC`, 8 C + 8 C++) | 16 | 108 | 8 | **0** |

Zero non-final FDEs carry the 4-byte padding mark in either toolchain.

### 2. Node #115 `.eh_frame` & `.eh_frame_hdr` (`boundaries.tsv`, `spans.tsv`, `summary.json`)

- **`.eh_frame_hdr`**: derived byte-for-byte from the 135,313 FDEs (`1,082,516 / 1,082,516` bytes equal, SHA-256 `f5b75e576a2eb73c5f41dec52ace27c4a1f12ea57ed6468ab315140ba14c4bc9`), with 3 contiguous CIE runs in `.eh_frame`.
- **457 end-of-object-padded FDEs**: every marked FDE has `trailing_nops` in `{4, 5, 6, 7}` (`4`: 83, `5`: 76, `6`: 132, `7`: 166), and **all 457 are in strictly increasing `.text` VA order within their CIE** (`padded_eh_order_vs_text_out_of_order == 0` for CIE 0, 1, and 2).
- The very last `.text` FDE (`0x63f09f0..0x63f0a00`) is itself padded, so the 457 markers partition all 135,313 FDEs into **457 exact end-of-object-terminated `.text` spans** (`spans.tsv`).

| CIE | CIE VA | Total FDEs | Padded FDEs | `.eh_frame` vs `.text` out-of-order (all) | Out-of-order (padded) |
| --- | --- | ---: | ---: | ---: | ---: |
| 0 (no personality) | `0xca6ed8` | 82,631 | 197 | 30 | **0** |
| 1 (`rust_eh_personality`) | `0x103d604` | 48,005 | 232 | 0 | **0** |
| 2 (`__gxx_personality_v0`) | `0x13d7108` | 4,677 | 28 | 1,901 | **0** |
| **Total** | | **135,313** | **457** | **1,931** | **0** |

Note on CIE 2 out-of-order pairs: GCC splits C++ cold paths into `.text.unlikely` (placed separately in `.text`) while keeping hot and `.cold` FDEs together per C++ input object in `.eh_frame`. CIE 1 (Rust) has zero out-of-order FDEs.

### 3. Catalogue owner annotations (snapshot `1d8069ee0d70`)

Joining the 457 boundaries and 457 spans against `research/catalogue/byte-coverage.json` (`1d8069ee0d70667b922830d504791b119418a434c9d1682e7861f4b768c7a069`):

- **By owner of the padded boundary FDE**: `vendored-crates` (170), `native-libraries` (149), `rust-alloc` (39), `rust-core` (39), `uncompared` (26), `compiler-builtins` (10), `rust-std` (9), `transport` (5), `abci` (2), `action-wire` (2), and 1 each for `consensus`, `evm`, `foundation`, `info-api`, `node-runtime`, `storage`.
- **Owner transitions across boundary**: 168 of 457 padded boundaries immediately change owner at the next `.text` FDE.
- **Span homogeneity**: 184 of 457 spans have 100% homogeneous owner; 17 spans are single-FDE (1-function) objects.

## Correction (`RE-002-i11391-dependency-unit-order`)

The padding is on the last FDE **record** of an object. LLVM groups the records by CIE, those
without a personality first (779 of 779 ThinLTO objects). For the 260 marked FDEs that have a
personality, functions without one can still follow in the same object: `0x5ce09a0` and
`0x161ffc0` lie inside a tokio and a chrono unit. The object then ends after the mark and before
the next function with a personality. So the `.text` spans of `spans.tsv` are not exact for those
marks. The marks, the compiler rule and the `.eh_frame` results are not affected.

## Controls & limitations

- Six built-in negative controls in `boundaries.py` (all rejected in `offline.log` and `tests/test_fde_object_boundaries_11364.py`): dropping a boundary row, altering `trailing_nops` to 3, substituting an unpadded FDE VA as a boundary, corrupting a span FDE count, altering `summary.padded_fdes`, and altering `.eh_frame_hdr` SHA-256.
- **Limitation**: an input object whose final FDE already ends on an 8-byte boundary carries no padding mark (`RE-002-i11364-padding-positions` / `RE-002-i11364-padding-object-census`), so each of the 457 spans contains one or more input objects (`>= 1`) and ends at a proven input-object boundary. When `research/catalogue/byte-coverage.json` grows on later commits, `boundaries.py` continues to enforce all binary-derived columns strictly while checking catalogue-derived annotations whenever `catalogue_sha256` matches.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-fde-object-boundaries
python3 -B "$P/boundaries.py"                    # verify tables & 6 negative controls (no compiler)
python3 -B "$P/boundaries.py" --check-compilers  # also verify rustc 1.95.0 & GCC 13.3.0 padding rules
python3 -B -m unittest tests.test_fde_object_boundaries_11364 -v
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
