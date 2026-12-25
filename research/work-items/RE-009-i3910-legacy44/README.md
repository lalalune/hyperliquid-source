# RE-009 #3910 · Legacy Zstd frames inside Storage table blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inputs checked at `cb12f9d46c1941828caf04bba57ba0130c8d7059`.
The captured ELF was read as data. Only separately compiled, licensed
libraries ran on synthetic inputs. No production or dependency changes.

**All seven historical Zstd decoders are reachable if a suitable block
exists.** Both RocksDB tags 7 and 64 take this path. Neither tag forces
an old inner format. The normal Zstd writer uses modern magic under both
tags, with or without a prepared dictionary. The
[option audit](../RE-009-i3910-option-audit/native.log) found default Snappy
for Exchange, Rpc and EvmState. This is evidence for compatibility with
pre-existing tables. No production table containing a legacy frame was
observed.

## From Storage to the size check

[verify.py](verify.py) replays the
[zstd43](../RE-009-i3910-zstd43/README.md) Storage ingress including
the blocks41 receiver and method checks. The conditions include an SST
read with the supported table type, successful I/O, applicable checksum
and compression flags, and no decoded cache hit. The individual trace is
in [logs/branches.log](logs/branches.log). `0x616c010` parses the RocksDB
varint32 output capacity. The call at `0x616c1c6` enters
`ZSTD_decompress_usingDict` at `0x628dee0` then
`ZSTD_decompressMultiFrame` at `0x628cec0`. The selected raw dictionary
bytes can be empty. A standard frame, skippable frame and legacy frame
can all occur in one buffer.

The version-specific frame-size scanner runs before the codec. It counts
an upper bound of 128 KiB per inner data block. The scanner's bound is
distinct from the caller's capacity. An error or impossible extent stops
dispatch. At `0x628d9a5` a static context would take the memory-allocation
error at `0x628de18`. Direct native controls returned 64 on every complete
compressed example with a static context and 72 on every truncated example.
RocksDB's cached contexts are dynamically created.

| Inner format | Magic in file | Scanner | Decoder | Sequence routine | Cases accepted / total |
| --- | --- | --- | --- | --- | --- |
| v01 | fd2fb51e | 62b1680 | 62b14b0 | 62ae530 | 19 / 33 |
| v02 | 22b52ffd | 62bb730 | 62bb800 | 62b2470 | 19 / 33 |
| v03 | 23b52ffd | 62c2200 | 62c22d0 | 62bc090 | 19 / 33 |
| v04 | 24b52ffd | 62c8ff0 | 62c90c0 | 62c2b10 | 19 / 34 |
| v05 | 25b52ffd | 62d1620 | 62d1260 | 62ca210 | 35 / 51 |
| v06 | 26b52ffd | 62da150 | 62d9db0 | 62d2920 | 37 / 60 |
| v07 | 27b52ffd | 62e3330 | 62e31a0 | 62de620 | 44 / 70 |

Addresses are hexadecimal. The last group includes one buffer containing
all seven generations. The first three decoders use sizable stack frames.
The measured decoder prologues reserve 0x2858 bytes for v01 and 0x22878 for
v02 and v03, excluding register saves and further calls. v04 allocates
0x22888 bytes. v05–07 create temporary contexts of 0x26898, 0x25488 and
0x25520 bytes respectively, freed after the one-shot decoder even on
codec errors. These sizes do not bound total memory consumption.

After the inner decoder returns, `0x628daf0` forwards errors. Success
reaches `0x628db01`, which calls `ZSTD_getFrameContentSize` at
`0x628c6e0` on the current source with the remaining input length. The
comparison rejects the error sentinel, accepts an exact length or
`UNKNOWN`, and otherwise sets corruption code 20 at `0x628db1f`.
v01–04 report unknown. v05's parameter parser zeroes its size field.
v06–07 can carry a positive length. Explicit zero maps to unknown for
these legacy formats. For declarations of 23 or 25 the inner decoder
still returned 24 bytes in all four trials. The enclosing API rejected
each one. The direct comparison used the public archive's
`legacy/zstd_legacy.h` helpers on 238 complete single frames per build.
At `0x628dc40` the output pointer and capacity advance by the actual
decoded length while the source advances by the scanned compressed size.

## Compressed cases that distinguish the generations

[fixtures.py](fixtures.py) constructs original wire inputs.
[outcomes.py](outcomes.py) checks structural lengths, first-frame content
size, whole-buffer bounds, expected bytes and error classes. Its parser
only handles the generated header forms.

* Each generation has raw blocks, real compressed blocks with one and
  two sequences, extra literals, overlapping copies at distance 3,
  four-stream Huffman literals and dynamic FSE tables. The basic match
  copies 16 bytes at distance 8 following the eight literals `AbCdEfGh`.
  The v01 four-way Huffman decoder interleaves its streams. Later versions
  concatenate segments. Literal RLE succeeds throughout. A full RLE block
  returns generic error 1 in v01–06 and succeeds in v07.
* A match can reference the previous block of a frame. Splitting that
  pair into two frames loses the history. The v01–04 outer dispatch
  calls a four-argument decoder and ignores the supplied dictionary.
  The v05–07 calls pass dictionary pointer and length. Raw dictionaries
  ending in `AbCdEfGh` and `98xy7654` produce different plaintext from the
  same zero-ID frame. Omitting the required history returns 20.
* v05–07 compare little-endian dictionary magic `0xec30a435`,
  `0xec30a436` and `0xec30a437` at `0x62d1478`, `0x62d9f98` and
  `0x62e3276`. In the malformed-header control only the matching version
  treats that magic as a formatted dictionary. The others use raw bytes.
  The positive synthetic dictionaries contain a two-symbol Huffman
  alphabet, three FSE tables with log 5 and counts 16/16, then history.
  v07 additionally has ID 9 and three repeat distances 2, 8, 4.
  A v07 frame requesting 9 rejects absent, raw and wrong-ID dictionaries.
  The matching dictionary succeeds. Zero repeat distance fails.
* With no preceding literals, the first repeat code selects distance 1
  in v01, v02, v05 and v06, and distance 4 in v03, v04 and v07. For the
  positive v07 formatted dictionary it selects 8. With preceding literals
  v07 can carry the last distance across blocks. `repeat-later` and
  `repeat-later-reset` differ only in v07 among v05–07. The short
  `prior-tables` experiment failed in v06 and v07 with code 72 before
  reaching table reuse. Six matches provide enough stream bytes.
  `prior-tables-long` then succeeds in v07 while v06 returns 20. Omitting
  the prior table or crossing a frame boundary returns 20 in both.
* An inline single-stream Huffman table followed by a repeat failed in
  all three newer versions. v05–06 returned 30. v07 returned 20 because
  the repeat path at `0x62e21f3` requires an X4 table. A formatted
  dictionary provides one. For four streams v07 selects X2 or X4 using
  the cost table at `0x9860e0`. The two long controls hold the ratio
  bucket at 2. With 7,680 literals the comparison is 3,938 versus 3,974
  and the repeat fails. With 7,936 literals it is 4,068 versus 4,057
  and the repeat succeeds, yielding 8,000 bytes. These are integer
  decoder-selection scores, not measured performance.
* v07's one-shot path updates the checksum state but the end-block
  branch at `0x62e2920` checks the remaining extent and returns the
  produced length. Both `c00000` and `ffffff` ends were accepted for
  the same flagged frame. This observation does not apply to streaming
  APIs or the enclosing RocksDB block checksum.

## Compiler and call evidence

[sections.py](sections.py) starts with the scanners, decoders, parameter
and context methods from the seven legacy translation units. It follows
local ELF references through code, constants, switch tables and pointer
arrays. The graph also includes four selected writer functions and the
outer size query. [sections.json](sections.json) records complete
pre-link section hashes, sizes and RELA fields from the public 1.5.6 build.
The section extraction never reads the node.

[placements.tsv](placements.tsv) records measured placements. These are
assumptions for relocation replay, with no new independent placement
credit. [trace44.py](trace44.py) checks complete FDE extents, linked
source records, every selected displacement, restored pre-link hashes,
signed switch words, dynamic relative slots and seven external PLT
bindings. [records.json](records.json) covers 122 FDEs, 16 shared with
zstd43, 368 selected direct transfers and six indirect sites. Of these
FDEs, the fresh compiler check covers 113 legacy and five other functions,
213,493 code bytes and 502 code relocations. It also checks 93 read-only
sections and six relocated data sections including 616 switch words
and 13 pointer slots. The other four FDEs use prior compiler records.

The v02–06 indirect dispatches use the version-specific Huffman tables.
v02 can preload X6 directly, with the two indexed alternatives X2 and X4.
The sixth indirect site frees the v07 context through its copied default
allocator at +0x54e8. Five 752-byte X4 stream helpers are byte-identical
in v02–04, v06 and v07. Only their caller edges distinguish these
placements. The verifier rejects swapping two identical helpers, shifting
the timing table, flipping the v07 end branch, replacing the free slot
with the allocator and nine separate fixture mutations.

On the write path `0x60e656f` reaches `CompressBlock`, then
`CompressData` at `0x60e40e0`. Tag 7 indexes `0x979c00`, while tag 64
takes `0x60e413a`. Both reach `0x60e4170`. Calls at `0x60e4216` and
`0x60e4247` select the prepared and raw dictionary APIs. Both tail-call
`0x62175d0`. Its header writer at `0x620e580` emits `0xfd2fb528` at
`0x620e6e0` in standard mode. The paired native writers confirmed this.

## Fixtures and replay

[cases.txt](cases.txt) is ASCII, one whitespace-separated case per line,
suitable for Rust `include_str!`.

```text
legacy VERSION NAME ROCKSHEX DICTHEX CAP STATUS CODE PLAINHEX SCAN FCS BOUND
```

`ROCKSHEX` includes the varint32 capacity and complete codec input.
It excludes the compression tag and four-byte block checksum. `-` means
empty bytes. `ok` rows provide exact logical output, sometimes shorter
than capacity. `codec-error` rows use a positive Zstd error number.
`SCAN` is the first compressed frame length or `error-72`. `FCS` is the
first frame's declared length or `unknown`. `BOUND` is the whole-buffer
upper bound or `error`. See [logs/native.log](logs/native.log) and the
[1.5.6](logs/10506-blocks.log) and [1.6.0](logs/10600-blocks.log) results.

Both builds agreed on 192 successes and 122 codec errors.
[blocks.cc](blocks.cc) first gates positive inputs on bounded direct
success. Each build passed all 2,304 serialized-block reads across tags
7 and 64 and table format versions 0 through 5. It also passed 24 modern
writer round trips. These are API calls on synthetic blocks with a dummy
trailer after the tag. File integrity, complete SST construction and
dictionary lookup are outside this test. All codec failures stay below
RocksDB's unchecked release-mode result publication. The conditional
reader must handle such errors safely.

[ffi.rs](ffi.rs) independently consumes the cases through the existing
native checkpoint workspace's `zstd-sys 2.2.0+zstd.1.6.0` and checks all
314 outputs or error codes. That binding uses native C and unsafe FFI.
The main `node115-db` lock at this revision has no Zstd dependency.
No pure-Rust historical decoder is validated here.

From the repository root with the pinned target and Python dependencies
available, run the offline replay.

```sh
p=research/work-items/RE-009-i3910-legacy44
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

For native regeneration use Linux x86-64, GCC/G++ 13.3, binutils 2.42
and Rust 1.95.0. Use the archived checkpoint target from
[blocks41](../RE-009-i3910-blocks41/README.md) or the optional offline
Cargo command below. The 1.5.6 input is the locally cached
`zstd-sys-2.0.13+zstd.1.5.6.crate` with SHA-256
`38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`.
The shared [build script](../RE-009-i3910-zstd43/build.sh) verifies it
before extraction. Upstream license terms remain with those sources.

```sh
set -eu
p=research/work-items/RE-009-i3910-legacy44
w=$(mktemp -d)
native="$w/native"
crate=/absolute/path/to/zstd-sys-2.0.13+zstd.1.5.6.crate
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
nice -n 17 taskset -c 1 bash "$p/native.sh" "$native" "$w/result" "$crate"
python3 -B "$p/verify.py" --native "$w/result"
```

The recorded run reused the matching read-only checkpoint target on a
single low-priority Boat CPU. [logs/replay.log](logs/replay.log) includes
the fresh section comparison. No captured execution, production prevalence,
general streaming compatibility, exhaustive malformed-input result,
registry upgrade or whole-component equivalence is claimed.
