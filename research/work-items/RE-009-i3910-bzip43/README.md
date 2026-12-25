# RE-009 #3910 · BZip2 contents in an existing block-based SST

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. The executable was
read as data. All native runs used independently built public libraries
and synthetic records.

**Trailer tag 3 reaches BZip2 on both footer routes.** The
[Rust decoder](../../../src/node115-db/src/block_reader/block_contents/bzip2.rs)
handles one stream with bounded output. [Six new SST fixtures](expected.txt)
cover versions 0 through 5. The [Linux comparison](vectors.log) passed
1,425 requests, including obsolete randomized blocks. This is a
conditional read path. The [options audit](../RE-009-i3910-option-audit/)
still places Snappy as the normal writer setting. No evidence here shows
the default node writing BZip2 blocks or any particular checkpoint
containing them. No new byte coverage or global gate follows.

## Static read and error paths

[verify.py](verify.py) replays the 37 source-backed FDEs, point ingress,
DBImpl and block-based reader vtable bindings, dispatch tables and codec
names from [blocks41](../RE-009-i3910-blocks41/). That route requires
an SST lookup, the block-based reader, an enabled decompression flag,
a nonzero trailer tag and a successful checksum when verification is on.
At 0x6158797 the payload, tag and footer version reach
UncompressSerializedBlock, then UncompressBlockData at 0x616c010
through 0x616d054. [records.json](records.json) adds the 247-byte Status
constructor, six linked BZip2 FDEs totaling 22,868 bytes, 14 call checks,
83 instruction checks and disassembly excerpts. All six bodies match
the [linked C comparison](../RE-002-node115-bzip2-c-link/) with no
masks. The constructor call's C1 spelling resolves to the C2 body.

| Footer | Tag 3 signed entry | Landing PC | Native starting capacity |
| --- | --- | --- | --- |
| 0, 1 | 0x97ba6c relative to 0x97ba60 | 0x616c4c3 | Next 4096-byte boundary strictly above five times the compressed size, clipped at u32 maximum |
| 2–5 | 0x97bb70 relative to 0x97bb64 | 0x616c9c3 | Varint32 preceding the BZh stream |

0x616c09d compares the version with 1. The second route consumes a
single-byte prefix at 0x616cd5b or calls 0x61bd4f0 via 0x616ca0a.
The shift operates in 32 bits. A fifth terminating byte truncates its
high payload bits and a fifth continuation fails. A null fallback
goes through 0x616cad3 to the tag-specific error dispatch.

* Both routes initialize the decoder at 0x616c528 with verbosity and
  small mode zero. A nonzero initialization result goes to 0x616c41f.
  The stored payload length is narrowed to u32 at 0x616c549.
* The custom allocator and ordinary branches call BZ2_bzDecompress
  at 0x616c58b and 0x616cdfa. Status zero takes the growth loop. The
  multiplications at 0x616cc02 and 0x616cf05 use the same double 1.2
  at 0x4592c8 and truncate the result. Both loops copy the old capacity,
  add the difference to available output and retry.
* Status four reaches 0x616cb18. It subtracts the remaining space
  from the latest capacity, ends the decoder, and publishes the actual
  length at 0x616c1f7. There is no test of remaining input or equality
  with the initial capacity. The first valid stream wins.
* Other statuses end the decoder at 0x616c5a8 or 0x616ce17 and release
  its allocation. Tag 3 fails the comparisons with 7 and 6 via
  0x616c42d and 0x616cf9d. 0x616c34c resolves the name `BZip2`.
  The slice at 0x95ab50 says `Corrupted compressed block contents`.
  0x616c368 supplies code 2 and 0x61cf695 stores that byte in the
  Status object. The public status header names it `kCorruption`.
  The unsupported method path for tag 6 does not describe tag 3.

The decoder checks each block CRC at 0x630d3db and rotates the aggregate
left one before XOR at 0x630d3f4. On stream end it checks the aggregate at
0x630e10f. Both failures reach 0x630e11f, returning −4. This is distinct
from the SST's own trailer checksum. The block reader must still preserve
and verify the stored representation separately.

## Decoder and bounds

The module is safe Rust using the existing block-handle varint decoder.
It reads most significant bits first, decodes selector and byte ranks,
expands binary run digits, inverts the sorted rotations with one packed
u32 per row, undoes optional randomization, then expands runs of four
and the following repeat count. A level 1–9 bounds each transformed
column at 100,000–900,000 symbols. The largest requested column is
3,600,000 bytes. Its storage is reused across blocks. The 18,002-entry
selector buffer follows the 1.0.8 behavior of consuming excess unary
ranks, validating them and keeping only the supported prefix. Code
lengths must be 1–20. Each symbol consumes bits or fails.

* The caller's output limit applies both to a declared size and to each
  output append. A prefix above the limit returns `OutputLimit` before
  allocation. Otherwise failure reports the first requested length over
  the limit, which can span a run. Allocation reservation uses fallible
  operations. Capacity requests for the output stay within the limit.
  Per-block scratch has its own bound.
* With hints 0 through 4, truncating 1.2 times the initial capacity
  returns the same number. Every tested excess case yielded BZ_OK and
  a second identical no-progress result. Rust accepts values fitting
  such a hint and rejects the rest with `InvalidBzip2`, subject to the
  caller's limit. Hint 5 can grow to 6. Larger hints may overstate or
  understate the final length.
* A truncated stream can also leave the native stream API waiting for
  more input. The Rust reader stops at exhaustion. It rejects stream
  input or output beyond u32 range. It does not reproduce native stalls,
  wrapped growth, allocator-specific behavior or invalid pointer cases.
  These are bounded offline semantics. Full equivalence for malformed
  Huffman streams or multi-gigabyte buffers remains open.

### Randomization and attribution

0x631b055 isolates the randomization flag and 0x631b058 stores it at
state +0x14. The fast mode initialized at 0x630d110 checks that flag at
0x631cb91 and loads its first countdown from 0x64ff2a0 at 0x631cbce.
The stream loop tests the same flag at 0x630d450. Its reload at
0x630d53d, index check against 511 and post-decrement comparison with 1
at 0x630d567 select the low-bit flip. The mask applies to the inverse
column before run expansion, including a repeat-count byte.

The 512 countdown values are Julian Seward's BZ2_rNums data from the
[vendored randtable.c](../../../src/node115-db/vendor/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8/randtable.c),
SHA-256 `407054ca6f54cd737dbc26ceb6b7874b55a0fcff86c2eb23cbec2fbdbb884815`.
Only the protocol numbers are reformatted into Rust with the complete
[upstream license](../../../src/node115-db/vendor/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8/LICENSE)
at the data. Packaging the Rust module needs no C sources. The unit test
checks all numbers by sum and ordered fingerprint. Static replay compares
each word against the original licensed data and #115, independently
generates the 256 CRC entries at 0x64feea0, and tests one changed bit
per word. It also rejects both shifted switch entries, four neighbor
tags and one changed bit in every checked call displacement.

## Offline comparison

[native.sh](native.sh) reuses the pinned public RocksDB 8.1.1 archive
set and the existing SST save helper from blocks41. It rebuilds the
licensed seven C units of libbzip2 1.0.8 for both the RocksDB executable
and the independent streaming and buffer tests. The [native log](native.log)
records library and input hashes. [reference.cc](reference.cc) writes
12 fresh tables per run, reopens each under default Snappy settings,
reads both keys, verifies native checksums and compares the BZip2
payload with its corresponding plain data block. Each run also checks
a repeated stream, larger capacity, growth from five, invalid magic,
a damaged CRC and a sixth size byte. The two output files agree
byte-for-byte.

| Version | Compressed payload bytes | Prefix hex | Decoded bytes |
| ---: | ---: | --- | ---: |
| 0 | 78 | absent | 803 |
| 1 | 96 | absent | 861 |
| 2 | 79 | 9707 | 919 |
| 3 | 98 | d107 | 977 |
| 4 | 79 | 8b08 | 1,035 |
| 5 | 99 | c508 | 1,093 |

Each [fixture line](expected.txt) contains `sst VERSION 3 FRAMEHEX FOOTERHEX PLAINHEX`.
FRAMEHEX includes the five-byte trailer. The footer is the actual
48- or 53-byte suffix. No intervening metadata blocks are included.

[harness.rs](harness.rs) compiles the production module directly with
unsafe code forbidden, an error-type stand-in and the actual existing
varint crate. [vectors.py](vectors.py) drives the Linux binary and
independently compiled libbzip2. It covers all levels, 198 seeded inputs,
large and multiblock streams, small capacities, malformed varints, forced
selector boundaries through 32,767, invalid ranks, origins, lengths and
binary runs. A randomized stream flips 513 bytes, wrapping the table.
Additional synthetic cases hit a repeat count and reset the countdown
at a second block. The Rust unit test checks the exact unread tail of
a partial-byte ending. The public C stream API confirms four bytes remain
unconsumed after an independent fixture. Potential no-progress cases
use two bounded C stream steps, never the unbounded C++ loop.

**Retained failure.** [The first run](first.log) rejected a mutation
accepted by libbzip2. Among the 432 single-bit mutations of the 54-byte
sample, flips 248, 250, 256 and 258 (least-significant bit first within
each byte) overfill the second Huffman tree's prefix space. The sole
selector uses tree zero. The original extra global prefix-sum check
rejected these streams before symbol lookup. The native table builder
permutes by width and computes limits without that global rejection.
The final reader validates lengths and bounds each selected prefix.
It agrees on 412 rejected and 20 accepted mutations and all 54 proper
prefix truncations. The [Rust delta](first.patch) and
[extra vector cases](first-vectors.patch) preserve the initial inputs.
[first.sh](first.sh) reverses both in private scratch, checks both
original hashes and reproduces the same first failure
([replay](first-replay.log)).

## Replay

Run at the repository root with the pinned ELF in
`artifacts/node/115/hl-node`, Python 3.12 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-bzip43
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Before integrating, pass `--proposal PATH` to verify.py with the directory
containing the proposed src subtree. The [static log](offline.log) records
the successful local replay. The following independent Linux replay needs
the existing archive tree used by blocks41, GCC/G++ 13.3.0, Rust 1.95.0,
Python 3.12 and a new private scratch location. Set `NATIVE_TARGET` to
the directory containing `debug/build` and `TMP` to the private path.

```sh
p=research/work-items/RE-009-i3910-bzip43
bash "$p/native.sh" "$NATIVE_TARGET" "$TMP/native"
cmp "$p/expected.txt" "$TMP/native/expected.txt"
bash "$p/check.sh" "$TMP/native" "$TMP/current"
bash "$p/first.sh" "$TMP/native" "$TMP/first"
```

The runs recorded here used one CPU at nice 17 on an existing Linux
worker. The harness tests the decoder separately. The surrounding SST
reader must select tag 3 after parsing a valid footer, propagate
`InvalidBzip2`, `OutputLimit` and `Allocation`, and keep the original
payload, compression tag and checksum available to the integrity layer.
The standalone checks do not establish a complete database build,
all receiver identities or production runtime equivalence.
