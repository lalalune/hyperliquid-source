# RE-002 · Linked LZ4 safe-decompression functions in node #115

Five complete C functions from lz4-sys 1.9.4 match all 17,504 bytes after GNU ld resolves 46 operand relocations. The unlinked functions agreed at 17,342 positions and zero complete bodies. The linked comparison masks zero bytes.

**Target.** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The component allocation is foundation, under the native-libraries dependency. Registry baseline is `043140db1f03cf49f10d462436a5f385ad28abb3`.

**Source.** The crates.io lz4-sys 1.9.4 archive has SHA-256 `57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900` and records Git commit `0abc0a52af1f6010f9a57640b1dc8eb8d2d697aa`. The verifier compiles its unmodified `liblz4/lib/lz4.c` and header. Compiled output retains the [upstream BSD license](LZ4-LICENSE).

## Reproduce

From the repository root on Linux x86-64, run the build with the cached archive and Ubuntu 24.04 GCC 13.3.0-6ubuntu2~24.04.1 and GNU ld 2.42. GNU objdump reads the ELF PLT. The target stays offline and is only read as data.

```sh
python3 -B research/work-items/RE-002-node115-lz4-decode-linked/rebuild.py \
    ~/.cargo/registry/cache/*/lz4-sys-1.9.4.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld
```

Two clean builds each printed the following comparison artifact hashes.

```text
18cdab9d58019de386a0740048aa820551e010f55f9e1367ee4a6399eb2c0010  linked-code.bin
935a90cb5977511d62efd349192525b5cd0d7df33343d4283fe8122e57f5536c  linked-comparison.json
```

## Placement and checks

The original [wave-2 census](../RE-002-node115-native-libs-wave2-census/census.json) supplies each function's ELF VA, target FDE extent and unlinked body hash. The verifier recompiles with `-O3 -fPIC -ffunction-sections -fdata-sections`, authenticates each input section against those unlinked hashes, and checks every relocation offset, type and addend against the original census.

The complete, separately compiled 32-byte tables each have a single occurrence in target `.rodata`. These byte searches establish `dec64table` at `0x986260` and `inc32table` at `0x986280`, agreeing with [previous table and instruction observations](../RE-002-node115-lz4-offset-tables/README.md). The dynamic symbol labels in the target PLT independently identify `memcpy@plt` at `0x63f0a60`, `memmove@plt` at `0x63f0a70`, and `__stack_chk_fail@plt` at `0x63f0d70`. The linker resolves calls within the five compiled functions from the same object. Neither the object nor the linker script receives an instruction or operand copied from the target.

| Function | ELF VA | Raw equal before | Raw equal after | Relocations |
| --- | ---: | ---: | ---: | ---: |
| LZ4_decompress_safe_withSmallPrefix | 0x62e5080 | 2,892 | 2,914/2,914 | 6 |
| LZ4_decompress_safe | 0x62eb080 | 2,966 | 2,988/2,988 | 6 |
| LZ4_decompress_safe_withPrefix64k | 0x62ebc30 | 2,871 | 2,893/2,893 | 6 |
| LZ4_decompress_safe_forceExtDict | 0x62ec780 | 4,076 | 4,116/4,116 | 12 |
| LZ4_decompress_safe_continue | 0x62ed820 | 4,537 | 4,593/4,593 | 16 |

Swapping the two table placements changed 24 byte positions. Binding `memmove` to the actual `memcpy` PLT entry changed nine. Each control independently failed all five unmasked function comparisons. [linked-comparison.json](linked-comparison.json) retains per-function results, output offsets and hashes. The original source relocation records remain in the wave-2 census.

These five comparisons cover decoder code, local table operands and calls to external stubs under measured placement. They do not establish the runtime implementation behind each PLT entry, the rest of the LZ4 library, upstream version uniqueness or whole-ELF equivalence. All five are existing intervals. No new component gate is requested.
