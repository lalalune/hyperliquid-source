# RE-002 · Licences of the bundled C and C++ sources (#3929, RR-05)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: the sources this repository vendors for its #115 reconstruction. Nothing here describes the licences of the captured binary.

## Question

The [source and licence bill of materials](../RE-002-i3929-release-source-license-bom/README.md) reads only `package.license` of each
vendored crate. Several crates bundle C, C++ or assembly under other terms. Which of those files do the builds compile, and what terms do
they carry?

## Result

Three builds cover every vendored crate that compiles native code: `src/hl-node`, `src/node115-db/rocksdb-checkpoint` and
`src/node115-risk-spot-keyed-refresh`. A compiler wrapper recorded the files that 624 compiler commands read. Of those, 1,132 are bundled
sources.

| Crate | Compiled | Wording in the compiled files | Bundled, not compiled |
| --- | ---: | --- | ---: |
| `secp256k1-sys` 0.10.0 | 57 | MIT 41; none, covered by `COPYING` (MIT) or the crate's CC0 `LICENSE` 16 | 21 |
| `librocksdb-sys` 0.11.0+8.1.1 | 770 | GPLv2 or Apache-2.0: 738 (249 with a BSD notice, 3 with MIT or public-domain parts); BSD 26; none 6 | 485 |
| `zstd-sys` 2.2.0+zstd.1.6.0 | 86 | BSD or GPLv2: 84; MIT 2 | 16 |
| `lz4-sys` 1.11.1+lz4-1.10.0 | 8 | BSD 8 | 65 |
| `libz-sys` 1.1.33 | 26 | Zlib 23; none, covered by `zlib/LICENSE` 3 | 160 |
| `bzip2-sys` 0.1.13+1.0.8 | 9 | bzip2 (BSD style) 9 | 6 |
| `tikv-jemalloc-sys` 0.6.1 | 176 | none, covered by `jemalloc/COPYING` (BSD-2-Clause) 176 | 187 |

- No compiled file carries GPL wording alone, and none lacks a licence file above it. Where a compiled file names the GPL, it also names
  Apache-2.0 or BSD. The exception is `bzlib.c`, where "GPLd" is part of a message about the memtest86 program.
- 27 bundled files carry GPL wording alone and are not compiled: 25 `lz4` command-line and test sources, RocksDB's `ppc-asm.h`, and
  `range_tree/lib/util/dbt.cc`. They are in the source tree, so a source release redistributes them under those terms. `lz4` keeps the
  GPL text in `programs/COPYING` and `tests/COPYING`.
- `src/hl-node` compiles only `secp256k1-sys`. RocksDB, its compression libraries and jemalloc are in nested or standalone crates.
  Update of 2026-12-24: `src/hl-node` now links the RocksDB crate, so it also compiles RocksDB, snappy, bzip2, zlib, lz4 and zstd. The image
  ships 63 packages' notices and four source files whose notice no licence file repeats
  ([packet](../RE-012-i3929-hl-node-docker-delivery/README.md)).

## Notices in the runtime image

Until now `src/hl-node/Dockerfile` copied only the `hl-node` binary into the runtime image, without the notices that MIT and BSD-3-Clause
ask for in binary distributions. The builder stage now runs `src/hl-node/collect-notices.sh`, and the image holds the result in
`/usr/share/doc/hl-node`.

- **Vendored packages:** 25 of the 34 in `src/hl-node/Cargo.lock` are linked on Linux x86-64; the other nine run only
  during the build. `cargo tree` gives the list. The link command of a separate build received the same 25.
- **Bundled C:** the secp256k1 `COPYING` is copied with `secp256k1-sys`.
- **Rust standard library:** the toolchain's `COPYRIGHT-library.html` omits five packages that the link command also received:
  `addr2line`, `adler2`, `memchr`, `miniz_oxide` and `object`. Their sections are taken from the toolchain's `COPYRIGHT.html`.
  `linked-std-packages.txt` lists the third-party packages in the link command that came from the toolchain.

An offline image build (Docker 29.7.0, `--network=none`) gave the same files as a run on the host. The container became healthy as
`hluser`, and the binary is identical in two image builds (SHA-256 `7d8c933513b5d89323d3fe42a177fdb3055d858a45ec2753702baadd9267cb62`), one
from before the standard library sections were added.

Two limits remain. The toolchain has the `addr2line` text for 0.24.2, while 0.25.1 is linked. It names no separate terms for
`compiler_builtins`, so nothing is added for that crate.

## Method, controls and limits

`build.sh` builds offline with an empty `CARGO_HOME`. After each successful `-c` command, `ccwrap.sh` repeats it with `-M` and stores the
list of files read. `native_audit.py --record` maps these to tracked files. The jemalloc build script copies its tree, so those paths map
back to the copy's source or to its `.in` template. `compiled.json` also lists the 12 generated files.

The class comes from licence wording in the first 8,000 bytes of each file. It is text evidence, not legal advice. Whether two named
licences are alternatives was read from the headers and the projects' licence files for RocksDB, PerconaFT and zstd, not decided by the
script. Only the default features on Linux x86-64 were built; another platform or feature set compiles other files. The test rejects a
compiled source with GPL wording alone, a compiled source without a licence file and a changed licence text. It does not repeat the builds.

```sh
bash research/work-items/RE-002-i3929-native-source-licenses/build.sh work/native   # about 2 minutes on 16 cores
python3 research/work-items/RE-002-i3929-native-source-licenses/native_audit.py --record work/native
python3 research/work-items/RE-002-i3929-native-source-licenses/native_audit.py
```
