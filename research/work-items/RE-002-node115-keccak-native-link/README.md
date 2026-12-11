# RE-002 · CRYPTOGAMS x86-64 Keccak object in node #115

The complete 1,613-byte source-built object text matches node #115 at ELF VA `0x633a000..0x633a64d`. This includes the internal call from `KECCAK_ASM_SHA3_squeeze` to `KeccakF1600`, all four function extents, and the round constants. No byte was masked. Target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component allocation is foundation, dependency attribution is native-libraries, and the baseline commit is `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Build and compare

From the repository root on Linux x86-64, use the pinned sha3-asm 0.1.9 archive, Perl 5.44.0, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and GNU ld 2.42. The archive has SHA-256 `471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f` and records Git commit `ce6d06afb38e47234f42ccc66c254be9ebf0ad6e`. CRYPTOGAMS supplies the [license](CRYPTOGAMS-LICENSE) for the generator's assembly output.

```sh
python3 -B research/work-items/RE-002-node115-keccak-native-link/rebuild.py \
    ~/.cargo/registry/cache/*/sha3-asm-0.1.9.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld
```

The script runs the archive's scalar x86-64 Perl generator and x86_64-xlate translator with the ELF flavor used by this package. It compiles the generated assembly using the two x86-64 public symbol renames from build.rs. It links the single object at the first [wave-2 census](../RE-002-node115-native-libs-wave2-census/census.json) function VA. The call displacement comes entirely from two symbols in the object. Two clean builds gave the same outputs.

```text
67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875  linked-text.bin
6c8cba28aa744e6c121ecb28059da7ebed7452076a9e4ac6ab30fee374e62662  linked-comparison.json
```

## Results

The previous unlinked object agreed at 1,609/1,613 positions and three of the four function bodies. The linked object agrees at all 1,613 positions, including all 1,197 bytes across the four functions. The other 416 bytes are inter-function and end padding, eight zero quadwords, the 24 round constants, and the generator's terminating identification string. These bytes belong to the executable section, with the round constants occupying `0x633a540..0x633a600`. They are outside the four function extents.

The call at `0x633a4a5` uses an object PLT32 relocation against `KeccakF1600` with addend -4. GNU ld emitted `e8 36 fe ff ff`, reaching `0x633a2e0`. Changing its source callee to `__KeccakF1600` changed two linked bytes. Changing the first round constant from 1 to 0 produced exactly one mismatch at `0x633a540` while every function still matched. The complete source-linked section and both control hashes are retained in [linked-text.bin](linked-text.bin) and [linked-comparison.json](linked-comparison.json).

The four target FDE starts come from the authenticated target unwind index. At these placements the source FDEs reproduce all 192 bytes across the four records after computing each backward CIE reference and PC-relative function address. The shared CIE at `0xca6ed8` matches the 24-byte source CIE directly. The checker separately verifies body lengths, CFI instructions and padding. These metadata comparisons use measured target placement. Only the text section claim comes from the standalone GNU linker output.

Runtime dispatch, wrappers outside this object, dependency ownership elsewhere, and whole-program link layout remain open. The packet requests no component gate.
