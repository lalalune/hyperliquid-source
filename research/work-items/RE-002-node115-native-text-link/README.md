# RE-002 · Continuous native text through the final PLT of node #115

The [offline reconstruction](rebuild.py) matches **7,220,800 consecutive bytes** in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The compared span starts at the first BLST C function at 0x5d0ed60. It reaches the end of .text and includes .init, .fini and the entire .plt through exclusive VA 0x63f1ba0. The span's SHA-256 is `927ff00983ff078e7e73ad56448e2675955da62ae95838c4606da7e22f5546d9`.

This verifies the aggregate placement of existing source proofs, including the otherwise unmeasured bytes between them. It adds no overlapping registry credit. It covers the following contributions exactly once.

| Input | Additional bytes in the interval |
|---|---:|
| Source bytes of 12,354 baseline records | 7,137,231 |
| Remaining BLST assembly section bytes | 2,197 |
| Remaining Keccak assembly section bytes | 416 |
| Rebuilt popcount, CRT and PLT tail | 4,672 |
| Inter-section alignment emitted by LLD | 76,284 |
| **Total raw match** | **7,220,800** |

## Inputs and boundaries

At baseline `feaabb65f0ec573f1f03b38757ed6f0004f13e32`, the [window registry](../../byte-windows.json) contains 12,335 native-library, 17 compiler-builtins and two Zstandard records in this span. They cover BLST, RocksDB, Snappy, Zstandard, LZ4, zlib, bzip2, secp256k1, Keccak, BLAKE3, jemalloc and compiler helpers. The six separately registered Rust secp256k1 callbacks and the bzip2 error callback lie outside it. The [comparison](comparison.json) includes the hashes of 29 input files and a digest of the ordered window IDs, extents, source paths, offsets and raw hashes. Every candidate byte is read from a verified source build or produced by the linker. The authenticated capture supplies comparison bytes and layout evidence.

The interval contains **12,347 complete .text FDEs**. Of the baseline windows, 12,341 correspond exactly to FDEs and thirteen use assembly entry boundaries. Four further FDEs fall within the [complete BLST object](../RE-002-node115-blst-portable-link/README.md). The verifier checks them separately against the [four source functions](../RE-002-node115-blst-assembly-tail/README.md) whether or not they have since been registered individually. The remaining two are the glibc callbacks in the [CRT tail](../RE-002-node115-crt-plt-source-link/README.md). The 98-byte compiler popcount helper has a source symbol extent and no target FDE.

The complete BLST and [Keccak](../RE-002-node115-keccak-native-link/README.md) object sections replace the corresponding 128 and four baseline windows after verifying every overlapping byte. This restores internal assembly material, including alignment and Keccak constants. The verifier executes the signed-package CRT reconstruction anew and takes only its 4,672-byte tail. The earlier entry region and initial GOT.PLT bytes reported in that replay are outside the interval total.

## Placement and control

GNU as creates 12,225 executable input sections using the source bytes and their inferred alignments. For each section the smallest power of two from 1 through 64 that yields the next recorded VA determines the alignment. This need not be the original compiler's requested alignment. Rust 1.95.0 LLD emits every intervening gap. The linker starts 32 bytes before the comparison interval so that its output section base is 64-byte aligned. The verifier discards that synthetic prefix, checks the location of every input, then compares the entire contiguous output with the artifact. No normalization or masks apply.

Changing only the second input's inferred alignment from 16 to 8 produces 7,220,736 bytes, with 6,816,640 different or missing positions. The control digest and the alignment distribution are recorded. The [offline log](offline.txt) includes the nested CRT verification. Repeated independent links also produced byte-identical local files.

The result proves this combined file interval at the stated placements. The local reconstruction uses retained pre-linked source spans, so it does not derive a new build graph or independently recompile every input. Individual packets document those builds and licenses. Dependencies elsewhere in the node, historical library files, runtime behavior and the complete binary remain outside this claim. No combined code image is distributed.

## Replay

Run from the repository root with the pinned LFS target, Python 3.14.8, pyelftools 0.33, GNU binutils 2.47, zstd, gpgv and rustc 1.95.0 with bundled LLD 22.1.2. Start with a cache from the signed [CRT verification](../RE-002-node115-crt-plt-source-link/README.md#replay) or use its optional first fetch below.

```sh
p=research/work-items/RE-002-node115-native-text-link
crt=research/work-items/RE-002-node115-crt-plt-source-link
cache=$(mktemp -d)
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
export LC_ALL=C TZ=UTC
python3 -B "$crt/rebuild.py" --cache "$cache" --keyring "$keyring" --fetch
python3 -B "$p/rebuild.py" --cache "$cache" --keyring "$keyring" --output-code "$cache/first.bin"
python3 -B "$p/rebuild.py" --cache "$cache" --keyring "$keyring" --output-code "$cache/second.bin"
cmp "$cache/first.bin" "$cache/second.bin"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit the output-code option to verify without keeping a raw image. The node and intermediate linked images are never executed.
