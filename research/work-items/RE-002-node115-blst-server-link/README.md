# RE-002 · BLST server.c in node #115

The retained BLST C code matches **70,499 of 70,499 bytes** across ELF virtual addresses `[0x5d0ed60, 0x5d200c3)`. The corresponding C constants match **8,016 of 8,016 bytes** at `[0x954e00, 0x956d50)`. No comparison masks are used. The reference is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. All analysis is static.

| Coverage in the C text range | Functions | FDE bytes | Previously equal raw bytes | Linked equal raw bytes |
| --- | ---: | ---: | ---: | ---: |
| Existing windows with relocation differences | 116 | 68,818 | 62,641 | 68,818 |
| Existing exact windows | 4 | 371 | 371 | 371 |
| Previously unregistered functions | 16 | 247 | — | 247 |
| Total | 136 | 69,436 | — | 69,436 |

The remaining 1,063 bytes are linker-generated 0xcc padding. Every linked C symbol agrees with an entire target FDE and every target FDE starting in this range has one matching symbol. The [linked comparison](linked-comparison.json) records each source symbol, address, hash and offset into [the contiguous linker output](linked-code.bin). It also retains the pre-link hashes, raw comparisons and relocation counts. The 16 previously unregistered functions include short wrappers for both point groups, pairing operations, and two Pippenger tile entry points. The full section layout and linked branch destinations distinguish wrappers that share unlinked instruction bytes.

The 120 prior source hashes agree with the [vendor census](../RE-002-node115-vendor-census/census.json). The unlinked CPU initializer matches at 49 of 51 bytes and already has an exact [portable assembly packet](../RE-002-node115-blst-portable-link/README.md) candidate. The replay cross-checks that packet's 51,449 assembly bytes and 362 constant bytes as well. These overlaps, unchanged windows and linker padding add no function coverage.

## Build and placement evidence

The [BLST 0.3.17 crate](https://static.crates.io/crates/blst/blst-0.3.17.crate) has SHA-256 `c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe` and records Git commit `54e6e55674722fc2797ebb4bbb71b26d881eb4b8`. BLST is copyright Supranational LLC and distributed under [Apache-2.0](LICENSE-Apache-2.0).

Ubuntu GCC 13.3.0 compiles the unmodified portable `src/server.c` and `build/assembly.S`. The release build uses `-O2`, `-fPIC`, function and data sections, `-mno-avx`, `-fno-builtin` and `-D__BLST_PORTABLE__`. Rust LLD links both objects, retaining the 37 external roots listed in the report and collecting unreferenced sections. The root selection is a candidate based on the surviving exported functions and expected wrapper groups. A first link with provisional C bases determines relative function offsets and the live C constant block.

* The complete relocation-free bodies for `get_wval_limb` and the two Pippenger scratch-size functions each occur once. Subtracting their first-pass offsets gives the same C base three ways. The full first-pass C constant block occurs once.
* The assembly object's relocation-free `ctx_inverse_mod_384` function and its section offset identify the assembly base. The assembly constant section occurs once in target rodata. All 21 assembly references to `__blst_platform_cap`, outside the measured C code, agree on the same aligned BSS word.
* The imported `__stack_chk_fail` PLT entry jumps through its named JUMP_SLOT. LLD resolves the C object's 388 PC32, 1,531 PLT32 and 135 REX_GOTPCRELX relocations at these placements. No C operand is read to obtain its own displacement.

## Placement controls

| Deliberate placement change | Differing C text bytes |
| --- | ---: |
| C constant base −32 | 203 |
| Assembly text base +64 | 1,820 |
| Stack check PLT entry +16 | 92 |
| CPU feature word +4 | 1 |

Each control runs a separate link. All changed offsets are included in the report. This build establishes one working public source and linker configuration. Historical release identity, Rust-side users, exception table contents and whole-node equivalence remain open.

## Offline replay

The tested environment used Python 3.14.8 with pyelftools 0.33, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, and LLD 22.1.2 from Rust 1.95.0. Run from the repository root with the original crate archive available locally.

```sh
packet=research/work-items/RE-002-node115-blst-server-link
lld="$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
python3 -B "$packet/rebuild.py" /path/to/blst-0.3.17.crate --cc /absolute/path/to/gcc --lld "$lld"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two fresh temporary builds reproduced the following digests.

```text
c7b8f75ad158d9d06c1a0dddbf2c98ff2c778b8865ebf202358484390411db29  linked-code.bin
e2cedd4386a6d7fc42bce409c0a96072c36ee85a15fc3018a4770ba736afc643  linked-comparison.json
```
