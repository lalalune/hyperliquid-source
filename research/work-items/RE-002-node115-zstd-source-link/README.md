# RE-002 · Linking Zstandard source to node #115

The 356 newly placed function bodies agree at all **769,870 bytes**, up from 761,573 unlinked positions. The read-only layout independently matches all **21,980 bytes** from ELF VA 0x980c84 through 0x98625f. These results apply to Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, and the foundation component's native dependencies. All addresses below are unrebased ELF virtual addresses.

At baseline `1be086991fa0c2cfed7c72961074473ba3140f56`, the [vendor census](../RE-002-node115-vendor-census/README.md) and [second native census](../RE-002-node115-native-libs-wave2-census/README.md) had 440 Zstandard windows, 76 already raw-equal. This comparison resolves 264 more in the first cohort and 92 in the second. Eight still lack source-independent placement evidence. The denominator covers the registered cohorts only. Each previously submitted candidate and its version alternatives remain relevant, as Zstandard releases share source and emitted functions.

## Inputs and replay

The published [zstd-sys 2.0.13+zstd.1.5.6 archive](https://static.crates.io/crates/zstd-sys/zstd-sys-2.0.13+zstd.1.5.6.crate) has SHA-256 `38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`. Its bundled C sources and rebuilt sections retain the [Zstandard BSD license](ZSTANDARD-LICENSE). The build uses the second census's [manifest](../RE-002-node115-native-libs-wave2-census/zstd2013-156/Cargo.toml) with legacy and dictionary building enabled and its [lockfile](../RE-002-node115-native-libs-wave2-census/zstd2013-156/Cargo.lock). All ten locked archives are authenticated and unpacked into temporary storage on every run.

From the repository root, use the Ubuntu 24.04 GCC 13.3.0-6ubuntu2~24.04.1 toolchain with GNU binutils 2.42, Cargo/rustc 1.95.0 and Python 3.14.8 with pyelftools 0.33. Supply a directory containing each locked .crate archive. The toolchain directory must contain gcc, ar and ranlib.

```sh
p=research/work-items/RE-002-node115-zstd-source-link
python3 -B "$p/rebuild.py" --toolchain work/ubuntu-gcc13/bin --cache ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The offline replay reads the authenticated ELF only as data. Two clean builds gave the same results.

```text
356 newly matched bodies, 769870 code bytes, 21980 read-only bytes, 8 unresolved bodies
ea6aebe565505921ec2afe0a886c642aaf3f2fb9f1e3fdf5a461873978acb8be linked-code.bin
c9086201d25c869cd804bcd588d47746cb47e2246a17797f59289b6b4f9f2c1d linked-rodata.bin
e4914876a7f3f917cfc95a298152b49f6d18ab8d0fac8705fe90f535921eb435 linked-comparison.json
```

## How addresses were recovered

1. The replay locates source function sections among same-sized node .text FDEs. This initial search uses the instructions outside compiler relocation fields and possible GOTPCRELX relaxations. The placement hypothesis uses source section order for repeated shapes. When the earliest and latest increasing sequences coincide, the shared address is used. Neighboring independent unit anchors constrain repeated legacy bodies and short thunks. For six optimal-compression wrappers, two legacy allocator wrappers and a v03 trampoline, source order and alignment relative to larger anchors supply additional constraints. The complete assembly helper section occurs once in .text.
2. The first compiler switch table is located by solving its first signed cell using the source case destination, then verifying every cell. That seeds a single contiguous run of 162 non-merged sections in object and section order. The source bytes, 1,152 signed PC-relative switch cells across 60 tables and all zero alignment gaps reproduce the [full run](linked-rodata.bin). Shifting by four bytes breaks the comparison.
3. For each width of merged constants, the replay searches for every aligned occurrence of each distinct live source fragment. The unique shortest interval covering all 11 eight-byte fragments is 0x458e90..0x459b28. The corresponding interval for all 18 sixteen-byte fragments is 0x451220..0x456320. Each fragment has exactly one hit within its interval. These are inferred placement bounds, independently tested against the final function bytes.
4. Nine function-pointer tables are bound by the full vector of 82 source slots, including nulls, matching ELF RELATIVE relocations and unrelocated data. The named dynamic imports and PLT stubs supply GOT and external function addresses. The resulting [per-function records](linked-comparison.json) retain all 2,264 source fixups across the selected 356 distinct bodies. There are 1,364 PC32, 874 PLT32, nine GOTPCREL and 17 REX_GOTPCRELX fields.
5. The Python placement pass computes each signed 32-bit field as symbol or slot address plus the source addend minus the field VA. Eligible local REX_GOTPCRELX MOV sites relax to LEA. The final [source bodies](linked-code.bin) must agree byte for byte with entire node FDEs. No comparison masks remain. Moving the first resolved destination of every accepted build by one byte independently breaks that comparison.

Four addresses retain two byte-identical source alternatives. At 0x629f110, the alternative HUF_decompress1X2_DCtx_wksp fails at six bytes while HUF_decompress1X1_DCtx_wksp matches. The original candidate and the failed comparison are preserved. The remaining eight functions involve ambiguous string suffixes, zero-initialized storage and pool helpers. Their specific unresolved fields are recorded in the JSON. Whole-library and whole-ELF layout, runtime behavior and unique wrapper release identity remain open.
