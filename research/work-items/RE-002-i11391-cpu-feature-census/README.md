# RE-002 / #11391: node #115 CPU-feature census and target-cpu pair builds

- Component ID: `foundation` (build provenance, build plan field `target.cpu_features`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `3eb0fae87c3e9fddfb4404f048752e72b57ff099`.
- Claim status: observation (census, references, pair builds) and scoped
  inference (x86-64 baseline target CPU). No byte window, coverage or gate is added.
- Question (#11391 "CPU features"): which functions use AVX, BMI or other
  instructions beyond the x86-64 baseline outside runtime-dispatched code?
- Answer: **none.** Every one of the 70 FDE extents that holds a non-baseline
  instruction is either native-library code (37) or a Rust extent (33) whose
  every reference path reaches a CPU-feature detector within one to three levels.
  A `-C target-cpu` pair build of a #115-matched function reproduces it only at
  the baseline `x86-64`.

## Reproduce

From the repository root, offline, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e 2026-04-14), GNU ar:

```sh
python3 -B research/work-items/RE-002-i11391-cpu-feature-census/verify.py
```

`verify.py` runs `census.py` (re-derives `census.json` from the ELF; about 9 s
on 16 cores), `census.py --control` and `cpu_pair.py` (rebuilds and compares
`cpu-pair.json`; under 2 s), then checks `MANIFEST.sha256`. `--write` on either
script regenerates its JSON. Builds go to ignored `work/i11391-cpu-pair/`. The
target is never executed, emulated or linked against.

## Evidence

### Whole-binary census (`census.py`, `census.json`)

All 135,313 `.eh_frame` FDE extents (every FDE record; `tools/fde_extents.py`)
are decoded with Capstone, linear sweep inside each extent: 18,827,581
instructions, 0 undecodable bytes. An instruction is non-baseline when its
mnemonic belongs to SSE3, SSSE3, SSE4.1, SSE4.2, SSE4a, POPCNT, LZCNT, BMI1,
BMI2, ADX, MOVBE, AES, PCLMUL, SHA, RDRAND, RDSEED, CMPXCHG16B, PREFETCHW or
XSAVE, or is VEX/EVEX encoded (`v*`, mask `k*`). CPUID and XGETBV are counted as
detection. `F3 0F BC` (decoded `tzcnt`) is counted separately and not as BMI1:
on a CPU without BMI1 it executes as BSF, and LLVM and GCC emit it as
`rep bsf` for baseline `cttz` with an undefined zero result (6,554 in Rust code,
1,075 native, against 3 plain `bsf`).

| Extension | Rust/other extents (insns) | Native extents (insns) |
| --- | ---: | ---: |
| AVX/AVX2 256-bit (`ymm`) | 12 (849) | 0 |
| VEX 128-bit | 15 (591) | 0 |
| SSSE3 | 17 (78) | 2 (30) |
| SSE4.1 | 2 (10) | 0 |
| SSE3 (`lddqu`) | 2 (2) | 0 |
| SHA | 1 (56) | 1 (56) |
| BMI2 | 0 | 34 (971) |
| BMI1 (`andn`) | 0 | 2 (4) |
| LZCNT | 0 | 11 (34) |
| ADX | 0 | 6 (564) |
| POPCNT, SSE4.2, AES, PCLMUL, AVX-512, MOVBE, CMPXCHG16B, RDRAND | 0 | 0 |

There is **no POPCNT anywhere** in the image. Rust code computes population
counts in software: blake3 `Hasher::merge_cv_stack` (FDE `0x160b0e0..0x160b39f`,
registered raw-equal window `node115-rust-tls-rt-vendored-crates-160b0e0`) carries
all four SWAR masks `0x5555..`, `0x3333..`, `0x0f0f..`, `0x0101..`.

### Dispatch of the 33 Rust/other feature extents

For each such extent the census collects every direct `call`/`jmp`/`jcc` and
RIP-relative operand from another extent that lands inside it, then follows
callers backwards (at most three levels) until each path reaches *detector
evidence*: a RIP-relative use of the std_detect cache pointer slot `0x64dfa60`
or refresh slot `0x64dfa68` (both established in
`RE-002-node115-const-hex-avx2-dispatch` and `RE-002-node115-cpuid-field-map`),
or a call into an extent that executes CPUID/XGETBV. **33/33 resolve.**
`census.json` `rows[].references` and `intermediate_callers` list every site.
The groups, attributed through overlapping registered windows (`rows[].windows`,
informative and not part of the re-derived check):

| Group | Feature extents | Gate observed (first site) |
| --- | ---: | --- |
| const-hex `encode_ssse3` / `decode_avx2` | 14 | `0x143a6fa` `call *0x64dfa68`, `testl $0x200`, `je` around `call 0x1435a90` |
| httparse `simd::avx2` / `simd::sse42` | 4 | `0x2e57645` cached byte `0x64ffef0`, filled from `0x64dfa60` bit 11 at `0x2e5768c` |
| memchr `arch::x86_64::avx2` | 5 | `0x4756017` load `0x64dfa60`, `js` to `lea 0x4756080`, store to fn-pointer slot |
| rand_chacha / ppv-lite86 `impl_avx`, `impl_avx2`, `impl_sse41`, `impl_ssse3` | 5 | `0x5bba80d` load `0x64dfa60`, then tail jumps per feature |
| revm-precompile `blake2::avx2::compress` | 1 | `0x5bebacd` load `0x64dfa60`, `js` to `jmp 0x5c37750` |
| sha2 `sha512 avx2`, `sha256 shani` (cpufeatures) | 2 | `0x5c63e10` cached byte `0x64fe3f8` (init calls CPUID extent `0x5c5f500`); `0x5c63ee9` byte `0x64fe3f9` (init calls `0x5c66b70`, `0x5c66b50`) |
| compiler-builtins libm `fma_with_fma` / `fma_with_fma4` | 2 | `0x63f06a0` cached word `0x6728920`, init via CPUID extent `0x63f0730` |

The seven gates were also read in `llvm-objdump` disassembly (Ubuntu LLVM 18.1.3).

### Native extents (observation only)

The 37 native feature extents lie in `0x5d0ed60..0x63efd55`, whose windows are
already raw-equal to Ubuntu GCC 13.3.0 builds: blst 0.3.17 (`mulx`/`adcx`
`__mulx_*`, `sqrx_*`, `__smulx_*`, SHA-NI and SSSE3 SHA-256, with
`__blst_cpuid` at `0x5d20090`) and zstd 1.5.6 `*_bmi2` bodies (CPUID at
`0x6218920`, `0x628c0b0`). These are the libraries' own runtime-dispatched or
`target("bmi2")` variants. Sampled blst gates test the capability word
`0x65000d0` before branching to the feature body: `0x5d28e64` `testl $0x1`,
`jne 0x5d263a4` (`sqrx_mont_384x`); `0x5d20108` `testl $0x2`, `jne 0x5d21248`
(SHA-NI SHA-256). One extent, `blst_sha256_block_ssse3` `0x5d21580`, has no
reference from any FDE extent. Native dispatch is not CFG-proved here; the
native code has no VEX, POPCNT, SSE4.1 or SSE4.2 instruction at all, which a
non-baseline GCC `-march` would introduce.

### Pair builds (`cpu_pair.py`, `cpu-pair.json`)

The RE-001-i11391-r6w12 recipe (O3, overflow checks, 16 codegen units, PIC,
`embed-bitcode=no`) builds `src/node-runtime/vendor/zmij-1.0.23` four times,
changing only `-C target-cpu`. Comparison is against #115 FDEs
`0x5d0e880..0x5d0eadb` (603 bytes, SHA-256 `f5957945…`) and
`0x5d0eae0..0x5d0ed54` (628 bytes, `98f7a9a8…`), masking only the emitted
relocation fields.

| target-cpu | Candidate lengths | #115 windows reproduced | Non-baseline instructions |
| --- | --- | ---: | --- |
| `x86-64` | 628, 603 | 2/2 | none |
| `x86-64-v2` | 603, 631 | 0/2 | none; the 603-byte body differs at 4 unmasked bytes (offsets 32, 96, 304, 327: table displacements) |
| `x86-64-v3` | 618, 637 | 0/2 | 10 and 11 BMI2 (`shlx`/`shrx`) |
| `x86-64-v4` | 618, 637 | 0/2 | 10 and 11 BMI2 |

A one-bit change in the first unmasked byte of each baseline match is rejected
(2/2). The v2 difference is in constant-table displacements, not instruction
selection, so v2 is excluded here more weakly than v3/v4. The calibration
probe below closes that gap for the one v2 instruction that matters most.

Calibration: an independently written `probe_count_ones(x: u64) -> u32`
(`x.count_ones()`, O3) compiles to 90 bytes with the four SWAR masks and no
POPCNT at `x86-64`, and to 6 bytes with one POPCNT at `x86-64-v2`. #115's blake3
`merge_cv_stack` has the baseline form (no POPCNT, four masks).

## Results and limitations

- 70 extents hold non-baseline instructions; 33/33 Rust/other extents resolve to
  a detector; 37 native extents are library dispatch variants (not CFG-proved).
- `target.cpu_features` can move from `unresolved` to `inferred`: x86-64
  baseline (no `-C target-cpu` beyond `x86-64` and no global
  `-C target-feature`), for Rust and for the GCC-built C/C++.
- Detector evidence is "the referencing function consults a detector", not a
  dominance proof that the check guards the particular edge. The seven gates
  above were checked by hand. A function reached only through a pointer stored
  in data would be reported unresolved; none was.
- Per-crate or per-function `target_feature` that uses no instruction listed
  above cannot be seen. Instructions inside FDE-less code are not decoded.
- The census uses mnemonic classes from Capstone 5.0.7; operand-form subtleties
  (for example `pextrw` memory forms) are not separated.

Next question: whether `-C target-cpu=x86-64` was explicit or the default, which
the bytes cannot distinguish (the `x86-64` build is identical either way).
