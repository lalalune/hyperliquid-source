# RE-002 · Node #115 dependency evidence

All 131 vendored directories and eight private fork directories in the historical path inventory also occur in relocation-backed records with a filename, length, line and column. Every qualifying record has a matching RIP-relative address-load pattern in executable code. This provides a concrete address at which to investigate each directory, including those with no identically named compiled Rust comparison in the pinned catalogue.

The target is the Linux x86-64 ELF at `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The comparison and inventory snapshot is Git commit `043140db1f03cf49f10d462436a5f385ad28abb3`. The packet covers third-party dependencies and the Rust sysroot within RE-002. All observations are static.

## Directory and code evidence

| Path scope | Directories | Exact path spellings | Location-shaped records | Distinct path/line/column triples | Referencing LEA patterns |
| --- | ---: | ---: | ---: | ---: | ---: |
| z_vendor | 131 | 459 | 5,101 | 2,741 | 66,276 |
| z_forks | 8 | 47 | 712 | 322 | 1,070 |
| rustc library (alloc, core, std) | 3 | 110 | 1,209 | 361 | 19,035 |
| /rust/deps | 5 | 12 | 94 | 94 | 177 |

The reader walks the complete `.rela.dyn` table. For a type-8 symbol-zero relocation in `.data.rel.ro` it reads a 24-byte record, requires a filename slice wholly in `.rodata` with the complete path spelling and positive line and column, then scans `.text` for a seven-byte RIP-relative LEA pattern whose signed displacement resolves to the record. Distinct triples preserve the full path spelling. The repository's historical eight-fork and 131-vendor directory sets agree with this independent scan. The LEA search is a byte-pattern scan. Instruction boundaries and function ownership need separate verification for each candidate.

One witness is the sole record for `socket2-0.5.7`. At ELF VA `0x2e6c4a9`, bytes `48 8d 15 48 cb 5e 03` address `0x6458ff8`. Its relocation addend `0x437c59` names a 66-byte path ending in `z_vendor/socket2-0.5.7/src/sockref.rs`. The two u32 fields are 89 and 9. The existing decoded FDE at `0x11b4f80` covers `[0x2e6ba40, 0x2e6c57d)`. The reproduction command below starts disassembly at this FDE boundary. Each directory has its own witness and counts in [survey.json](survey.json).

Of the 131 vendor directories, 18 contain an explicit version, and all directories together give 124 distinct package names after using the original inventory's name/version split. The eight private fork directories are bincode-fork, hyper-fork, hyper-tls-fork, reth-chainspec, reth-ethereum-forks, reth-rpc-eth-types, reth-rpc-server-types and revm-precompile. The five auxiliary Rust directories record addr2line 0.25.1, gimli 0.32.3, hashbrown 0.16.1, miniz_oxide 0.8.9 and rustc-demangle 0.1.27. See the [versioned vendor archive checks](../RE-002-node115-vendor-inventory/README.md), [private patch anchors](../RE-002-node115-private-forks-patch-analysis/README.md) and [Rust distribution comparisons](../RE-002-node115-rust-stdlib-dependency-paths/README.md).

## Compiled source candidates

The 40,446 registered `vendored-crates` windows have 131 distinct leading package labels. A literal name join against the 124 directory-derived package names has 105 shared names, 19 path-side-only names and 26 label-side-only names. [survey.json](survey.json) lists all three sets. Each compiled label includes its window and byte counts, candidate version strings as written by the contributing packets, and an example window ID. The join ignores version and does not assign identical bodies to particular fork or vendor instances. The 19 names measure a gap in this specific join. For example, bzip2-sys has native comparisons, socket2 has two unequal-extent candidates, and keccak-asm can bring in sha3-asm.

The native comparison group contains 9,346 windows. Its labels refer to blake3, blst (also spelled BLST), bzip2-sys, librocksdb-sys, libz-sys, lz4-sys, secp256k1-sys, sha3-asm, tikv-jemalloc-sys and zstd-sys. Bundling can give a native library the name of the Cargo package that built it. Candidate labels include both libz-sys 1.1.22 and a 1.1.22/1.1.31 ambiguity. The separate zstandard group contains two additional windows. See the [native source-build and toolchain record](../RE-002-node115-native-libs-wave2-census/README.md).

Across all seven aligned dependency groups, 1,275 of 62,100 windows are raw-equal. The remaining 60,825 meet the catalogue's relocation-qualified comparison. Overall, 21,944,448 of 23,797,783 selected byte positions agree before normalization. The two socket2 candidates have target extent 227 and source extent 418 each. They stay outside both aligned denominators. The per-group output preserves relocation-operand counts from the snapshot. This survey introduces no normalization and awards no new implementation bytes.

## Dynamic dependencies

The authenticated ELF names seven direct providers. Its 498 versioned imports break down as follows. The machine-readable results include the GNU version namespace counts for each provider.

| DT_NEEDED owner | Versioned imports |
| --- | ---: |
| libc.so.6 | 255 |
| libstdc++.so.6 | 165 |
| libssl.so.3 | 30 |
| libcrypto.so.3 | 28 |
| libgcc_s.so.1 | 14 |
| libm.so.6 | 5 |
| ld-linux-x86-64.so.2 | 1 |

PT_INTERP names `/lib64/ld-linux-x86-64.so.2`. The repository's previous Ubuntu Noble package check resolves all seven providers and 19 transitive edges. The historical installed package digests and any libraries selected at runtime remain unknown. See the [loader package evidence and Jammy control](../RE-002-node115-ubuntu-runtime-closure/README.md).

## Reproduce

Run from the repository root with the authenticated target and the cited commit available locally. The capture is read as data. The only subprocess in the survey is `git show`, used to read the frozen catalogue and inventory. Recorded environment was Linux x86-64, Python 3.14.8, Git 2.56.0 and GNU binutils 2.47.

```sh
packet=research/work-items/RE-002-node115-dependency-survey
python3 -B "$packet/survey.py" --check
python3 -B "$packet/survey.py" | cmp "$packet/survey.json" -
objdump -d --start-address=0x2e6ba40 --stop-address=0x2e6c4bb artifacts/node/115/hl-node | tail -8
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The controls use the socket2 witness. A non-relative relocation, a pointer one byte into the pathname, a slot with only 23 bytes of remaining storage and a zero column each lose the record. The zero-column mutation also fails the target digest check. The target file is never modified.

## Open scope

A path and its reference identify a source location, including locations from inlined code. They give neither a complete function census nor the historical Cargo graph. The label join can miss aliases, non-Rust wrappers and alternative versions. Selected source bodies give no denominator for all dependency-owned code, data, unwind metadata, cross-crate helpers or final linked relocations. This packet changes no reconstruction gate. One specific follow-up is to compile the path-only crates starting from the recorded coordinates and check callers and inlined code against full #115 extents.
