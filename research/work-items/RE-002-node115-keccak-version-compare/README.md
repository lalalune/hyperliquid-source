# RE-002 · sha3-asm 0.1.8 versus 0.1.9 in node #115

- Component ID: `foundation` as research allocation only; dependency attribution remains `native-libraries`.
- Issue: #11391, the keccak/sha3-asm version-comparison item only.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `34a2c822faf4095c99f68369f7454be11e330e22`.
- Claim status: byte equality and generator identity are observations; version indistinguishability is the bounded inference from those observations.
- Scope included: the four previously registered sha3-asm functions (1,197 bytes) and their complete containing linked `.text` extent (1,613 bytes), built independently from the 0.1.8 and 0.1.9 crates.io archives.
- Scope excluded: Rust wrapper code, the exact dependency lock, runtime dispatch, behavior, other native libraries, and whole-program identity. No component gate is requested.

## Result

**Both versions reproduce every compared byte, so these native functions cannot settle the version.** The 0.1.9 result in [the existing native-link packet](../RE-002-node115-keccak-native-link/README.md) is a valid reproducing candidate, not unique version evidence. The new 0.1.8 build is equally valid. No registry entry or coverage denominator is added or changed.

The released `keccak-asm` manifests pair 0.1.8 with `sha3-asm = "0.1.8"` and 0.1.9 with `sha3-asm = "0.1.9"`. Consequently, the native assembly also cannot choose between those two `keccak-asm` releases. Exact crate-version selection remains with #11387 and needs evidence outside this native section.

| Crate | Archive SHA-256 | Recorded VCS commit |
| --- | --- | --- |
| sha3-asm 0.1.8 | `a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331` | `86468098f550e4e19bfead7212a242c67d679d58` |
| sha3-asm 0.1.9 | `471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f` | `ce6d06afb38e47234f42ccc66c254be9ebf0ad6e` |
| keccak-asm 0.1.8 | `dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee` | `86468098f550e4e19bfead7212a242c67d679d58` |
| keccak-asm 0.1.9 | `f32890f646914a263e39064295005972f0e95b928254061b2aca98445f304ee9` | `ce6d06afb38e47234f42ccc66c254be9ebf0ad6e` |

Both sha3-asm archives contain byte-identical `keccak1600-x86_64.pl` and `x86_64-xlate.pl` inputs. Their build scripts differ only in an MSRV-related string-leak implementation outside the generated assembly. Independent generator runs produced the same assembly SHA-256, `2c94d06e312e154b62bddca3edce77f8cb04f78a658cc7027620a349ee12d4be`. The independently compiled relocatable objects also had the same SHA-256, `fc3c5becbcc0d30a8a76ba93df09cc78d121231959e7de6f4f66b83101735586`.

New scripts, tests and documentation are MIT. The crates retain their BSD-3-Clause terms. The generated assembly retains its CRYPTOGAMS terms; the corresponding license is preserved in [the existing native-link packet](../RE-002-node115-keccak-native-link/CRYPTOGAMS-LICENSE).

## Target comparison

Addresses below are ELF virtual addresses. The source builds use the same public symbol renames as `sha3-asm/build.rs`, and GNU ld places the single object at `0x633a000`. The internal squeeze call is resolved by the linker; no target bytes are copied into either build.

| Function | Target VA interval | Bytes | 0.1.8 raw equal | 0.1.9 raw equal |
| --- | --- | ---: | ---: | ---: |
| `__KeccakF1600` | `0x633a000..0x633a2d8` | 728 | 728 | 728 |
| `KeccakF1600` | `0x633a2e0..0x633a363` | 131 | 131 | 131 |
| `KECCAK_ASM_SHA3_absorb` | `0x633a380..0x633a460` | 224 | 224 | 224 |
| `KECCAK_ASM_SHA3_squeeze` | `0x633a460..0x633a4d2` | 114 | 114 | 114 |
| **Total functions** | four existing FDE extents | **1,197** | **1,197** | **1,197** |
| **Complete linked section** | `0x633a000..0x633a64d` | **1,613** | **1,613** | **1,613** |

Before linking, each object agrees at 1,609/1,613 section positions. Its one `R_X86_64_PLT32` relocation at section offset `0x4a6`, addend `-4`, resolves the squeeze call to `KeccakF1600` at section offset `0x2e0`. After independent linking, both complete outputs have SHA-256 `67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875`. Both retained binaries are included separately even though they are identical.

## Corruption controls

The build repeats two source-level controls for each version. Changing the squeeze callee from `KeccakF1600` to `__KeccakF1600` produces exactly two mismatches at section offsets 1190 and 1191. Changing the first round constant from 1 to 0 produces exactly one mismatch at offset 1344. Thus the comparison detects both a relocation-sensitive difference and a data difference outside the four function extents. Control hashes and mismatch offsets are in [comparison.json](comparison.json).

## Reproduce

The recorded host is Linux x86-64 with glibc 2.39, Python 3.12.3, Perl 5.38.2, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and GNU ld 2.42. The target is only read as data; neither it nor either linked fixture is executed. Crate archives are authenticated by the hashes above. All scratch files are created under the repository's ignored `work/` directory and removed automatically.

From the repository root, with the four archives in the Cargo cache:

```sh
python3 -B research/work-items/RE-002-node115-keccak-version-compare/compare_versions.py \
  --sha3-asm-018 ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/sha3-asm-0.1.8.crate \
  --sha3-asm-019 ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/sha3-asm-0.1.9.crate \
  --keccak-asm-018 ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/keccak-asm-0.1.8.crate \
  --keccak-asm-019 ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/keccak-asm-0.1.9.crate \
  --cc /usr/bin/gcc --ld /usr/bin/ld
python3 -m unittest tests.test_node115_keccak_version_compare -v
```

Omitting `--output-dir` makes the script rebuild both versions and require byte-for-byte equality with all three retained outputs. To regenerate rather than check, add `--output-dir research/work-items/RE-002-node115-keccak-version-compare`. The verification and focused-test transcript is in [offline.log](offline.log).

## Limitations and next question

This settles the requested controlled comparison, not the original dependency version: both candidates are indistinguishable here. It does not weaken or duplicate the four existing raw-equal native-library windows. The 1,613-byte section claim includes 416 bytes outside the function extents, including padding, constants and the generator identification string; it is not a new registered window. Whole-ELF, wrapper, lockfile and behavioral equivalence remain unmeasured. The next useful discriminator is target-grounded Rust wrapper code or a dependency-lock record, tracked separately under #11387 rather than inferred from this assembly.
