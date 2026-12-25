# RE-009 #3910. Modern Zstandard blocks in Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. The adjacent
[Zstd dispatch packet](../RE-009-i3910-zstd43/README.md) provides the
reader, wrapper, compiler and table-format evidence. This packet adds a
bounded, independently written Rust decoder for the modern dictionary-free
part of that route and tests it offline. The captured node was never run.

## Evidence and interpretation

[verify.py](verify.py) hashes the node, checks seven complete FDE extents
and decodes the six direct calls recorded in [offline.log](offline.log).
The RocksDB dispatcher at `0x616c010` calls `0x628dee0` at `0x616c1c6`.
This reaches the multiframe decoder at `0x628cec0`, which calls
`0x62aa0a0` for compressed blocks. Those blocks reach literal decoding at
`0x62a04b0`, including a four-stream Huffman reuse call to `0x629f1c0`,
and sequence headers at `0x62a9ce0`. Symbol interpretations also use
RE-002-node115-native-zstd-block-decode-linkage,
RE-002-node115-native-zstd-huf-decode-linkage and
RE-002-node115-zstd-default-sequence-tables.

The Rust implementation generates literal and match ranges arithmetically,
spreads normalized counts, and computes the transitions used to read
sequences. [dump.rs](dump.rs) runs only in a temporary test copy, with no
node input. It enumerates the lowest and highest transitions of every
state in [tables.tsv](tables.tsv). The verifier re-encodes all 160 rows
plus three headers from those results, compares the 1,304 unmasked bytes
against node read-only data, and checks each RIP-relative load. Controls
change each start displacement by one and perturb the first bit of each
record separately.

| Alphabet | Address | Reference | States | Bytes including header |
|---|---|---|---:|---:|
| Literal length | 0x9839c0 | 0x62a9f70 | 64 | 520 |
| Offset | 0x9838a0 | 0x62a9ea1 | 32 | 264 |
| Match length | 0x983680 | 0x62a9f24 | 64 | 520 |

These are comparisons to the generated decoder, without adding matched
windows to any inventory. Rust and harness code are MIT. The format is
specified in RFC 8878 sections 3–4. The verifier also independently checks
the symbol frequencies, additional bits and bases with the vendored
`zstd-sys-2.2.0+zstd.1.6.0/zstd/lib` headers
`common/zstd_internal.h` and `decompress/zstd_decompress_internal.h`.
Zstandard is copyright Meta Platforms, Inc. and affiliates under its
[BSD terms](../../../src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/zstd/LICENSE).
The native runs use that public library and locally cached
`zstd-sys-2.0.13+zstd.1.5.6.crate` under the same terms.
No C or assembly is linked into the Rust implementation. Existing
`node115-block-handle-codec` and `twox-hash` supply the varint reader
and XXH64 checksum. The separate C++ programs serve only as test oracles.

## Decoder contract and limits

The four Rust files under `src/node115-db/src/block_reader/block_contents`
are pinned in [build.log](build.log) and the verifier. The caller supplies
the bytes **after** trailer removal for tag 7 or 64, including the RocksDB
varint32 destination capacity on formats 0 through 5. The limit applies
to that prefix even for empty input after the prefix, a skipped frame,
or a missing content size. A smaller actual result is permitted. The
decoder grows output fallibly as needed, caps it cumulatively, and resets
the entropy tables, repeat offsets, history and checksum at each modern
frame. It handles skips, concatenations, raw/RLE/compressed blocks, raw,
RLE, one- or four-stream Huffman and treeless literals, FSE weight
streams and predefined, RLE, custom and repeated sequence tables. The
one-shot receiver uses available frame history. This is not a streaming
window-enforcement claim.

A zero frame dictionary ID cannot select a table dictionary reliably.
[dictionary.cc](dictionary.cc) changes the initial repeat offset in a
synthetic full dictionary, suppresses ID and checksum in a tiny frame,
and decodes identical bytes to `XYZZZZ` without the dictionary and
`XYZYZY` with it. Both libraries show this outcome. The dictionary-free
entry point assumes that the caller has established absence of the table
dictionary. Nonzero IDs and impossible references reject. Raw and trained
dictionary support and legacy frames 0.1–0.7 are outside this snapshot.
The 14 eligible legacy-only and mixed cases explicitly require rejection
here even when the native codec accepts them. They are exclusions from
native parity.

## Differential results and preserved failures

* [initial.log](initial.log) records the first 716 checks. Extending them
  to 1,331 exposed [12 discrepancies](probe.log). Ten oversized raw or
  RLE blocks fit the native destination despite exceeding the nominal
  window. Both 64-bit all-ones content sizes act as unknown-size
  sentinels. [probe.patch](probe.patch) and
  [probe-sequences.patch](probe-sequences.patch) recover the earlier
  sources in isolated scratch for a failing replay.
* [post.log](post.log) records zero discrepancies on the same 1,331
  questions after the corrections. This includes the 12 upstream SST
  block payloads and limits, 36 dictionary-free modern cases, 12 absent
  dictionary rejections, 14 explicit legacy exclusions, 320 fresh
  encoder outputs, 310 shortened capacities and 615 further checks.
  The latter include all 256 descriptors, all 256 window bytes and
  every skippable magic. Native 1.6.0 differs from 1.5.6 on ten block
  bounds. This reconstruction uses the 1.5.6 behavior supported by the
  pinned compiler evidence.
* [more.py](more.py) adds 6,573 comparisons. These include 440 fresh
  diverse inputs, 56 size/staging or literal-boundary cases, 4,072 bit
  flips, 505 truncations and 1,500 malformed payloads. The independent
  block walk counts 5,620 compressed blocks including 2,342 Huffman
  tree reuses and all three kinds of sequence-table reuse. With both
  unmodified native libraries on this Linux CPU, **350 bit flips remain
  different**. [fast-initial.log](fast-initial.log) retains that failure.
  [gaps.tsv](gaps.tsv) records the exact bit positions, compressed hashes,
  accepted lengths and output hashes. [gaps.py](gaps.py) regenerates and
  compares each one. Every discrepancy occurs in sample 2, a four-stream
  frame with no content size or checksum.
* Compiling only the public 1.5.6 Huffman object with its supported
  `HUF_DISABLE_FAST_DECODE` option and relinking that comparison process
  yields [zero discrepancies](scalar-initial.log) with Rust on the same
  6,573 comparisons. Fast paths can finish after producing the requested
  literal lengths where the fallback requires exact stream termination.
  Rust retains the strict termination checks. The native libraries also
  disagree with each other on 18 staging and sequence bounds beyond the
  first suite. The fallback comparison isolates the Huffman difference.
  It cannot establish which CPU path a live deployment takes. These are
  offline behavioral results, without full malformed-input parity, a
  runtime capture, or machine-code equivalence.

## Replay

From the repository root, use the pinned #115 artifact and this exact
dictionary-free source snapshot. If later work has extended the source,
set `CODEC_ROOT` to a scratch directory containing the restored source
paths. The raw dictionary packet provides that restoration.

```sh
p=research/work-items/RE-009-i3910-modern43
z=research/work-items/RE-009-i3910-zstd43
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$z/verify.py"
python3 -B "$p/verify.py" --proposal "${CODEC_ROOT:-.}" | cmp - "$p/offline.log"
```

For a fresh native replay use Linux x86-64, GCC/G++ 13.3.0, binutils 2.42,
Rust 1.95.0, Python 3.12.3 and a CPU with the accelerated Huffman path
used by [build.log](build.log). The strict log comparisons intentionally
detect changes in native behavior or toolchain outputs. Use the cached
crate and a read-only offline native target from the Zstd dispatch
packet. [pinned.log](pinned.log) records the pinned build. Both static
libraries' hashes are checked before link.

```sh
w=$(mktemp -d)
cache=/absolute/path/to/local/cargo/registry/cache/index-directory
native=/absolute/path/to/existing/blocks41/native-target
nice -n 17 bash "$z/build.sh" "$cache/zstd-sys-2.0.13+zstd.1.5.6.crate" "$w/z156"
nice -n 17 bash "$p/build.sh" "$w/check" "$w/z156" "$native"/debug/build/zstd-sys-*/out/libzstd.a
nice -n 17 bash "$p/run.sh" "$w/check" >"$w/replay.log" 2>&1
cmp "$p/replay.log" "$w/replay.log"
```

[run.sh](run.sh) requires both expected failures and both successful
runs and compares each complete log, table and mutation ledger. The
[replay transcript](replay.log) retains counts and hashes of inputs
and Rust responses. The table and mutation checks are independent of the
captured code. The Rust driver compiles with overflow checks and denies
warnings, including all five unit controls.
