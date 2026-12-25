# RE-009 #3910. Raw Zstandard history in Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends the [modern43 decoder](../RE-009-i3910-modern43/README.md)
with raw dictionary history. It keeps that packet's dictionary-free
entry point and tests. It builds on the dispatch evidence in
[Zstd43](../RE-009-i3910-zstd43/README.md) and the table handles in
[dicttable44](../RE-009-i3910-dicttable44/README.md). Their recorded bases
are `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d` and
`c295616751a1ad74f1c2441cd8f9eb0902e19035` respectively.

## Contract

The two source changes are in `zstd.rs` and `zstd/sequences.rs` under
`src/node115-db/src/block_reader/block_contents`. The versioned delta
[raw.patch](raw.patch) runs from modern43 to this snapshot. All four Rust
source hashes are checked in both directions by [restore.py](restore.py).
The new parent-visible method is

```rust
fn decode_with_dictionary(data: &[u8], limit: usize, dictionary: &[u8])
    -> Result<Vec<u8>, ContentsError>
```

The caller supplies a tag 7 or 64 payload including RocksDB's varint32
capacity and excluding the five-byte trailer. It must provide the history
bytes selected by that table's metadata. The empty slice means no
dictionary. The existing capacity and limit precede frame decoding.
At each modern frame the decoder creates a fresh entropy state and
initial distances 1, 4, 8. A match can start entirely inside the borrowed
history, cross into the current frame, then repeat bytes it just produced.
The history contributes to neither the output limit nor the checksum.
The copy uses checked subtraction before indexing and never reads a
preceding frame. The dictionary-free entry point passes an empty slice.

For this specific snapshot, full dictionary magic and length at least
eight return `UnsupportedZstdDictionary` on a modern frame. Full
dictionaries can also change initial distances, sequence tables and the
Huffman tree. The exclusion is intentional, including when a frame ID
is absent. Skip-only inputs need no initialization. Nonzero frame IDs
reject on the raw path. Trained and legacy dictionary formats and table
metadata resolution are outside this snapshot.

## Why short histories matter

[verify.py](verify.py) checks the pinned ELF against four FDE extents
and full body hashes and decodes 57 selected instruction predicates with
Capstone. [offline.log](offline.log) lists the observations. Seven local
operand changes to two calls, history offsets, the length threshold, the
magic and a branch destination invalidate the predictions.

* The wrapper at `0x628dee0` pushes a null prepared dictionary and the
  raw length. The multiframe function at `0x628cec0` keeps the raw
  pointer from R9 at `rsp+0x28`. The null object bypasses replacement
  at `0x628cf08`. At `0x628cf69` it selects the call at `0x628d248`
  with the context, raw pointer and length.
* `0x628cc30` clears ID at context+0x75f8. Null or empty input returns
  immediately. `0x628cd10` and `0x628cd14` send nonempty lengths 1–7
  **to the raw history stores**. Longer inputs take the same path
  unless the little-endian magic is `0xec30a437`, which instead reaches
  ID loading at `0x628cd40` and entropy loading at `0x628cd4f`.
* The raw branch writes the base at +0x74d0 and +0x74c8 and the end
  at +0x74c0. Successful initialization returns via `0x628d254` to
  `0x628cf87`, which prepares the call to `0x62aa6a0`. For nonempty
  noncontiguous output, that function subtracts the base from the end,
  subtracts this length from the new destination, then writes the virtual
  start and previous end as a pair at +0x74d0. This accounts for the
  borrowed prefix used by matches before any frame bytes exist.

These are static observations and an interpretation consistent with the
licensed source. They add no function matches or runtime coverage.

## Offline controls

Eight Rust tests pass with warnings denied, including all five
dictionary-free controls. The independent process [reference.cc](reference.cc)
uses public Zstandard 1.5.6 and 1.6.0 archives pinned in [build.log](build.log).
The Rust harness forbids unsafe code and uses the same existing dependencies
as modern43. No native codec is linked to it. No captured node was executed.
New source is MIT. Zstandard is copyright Meta Platforms, Inc. and affiliates,
with the [BSD license](../../../src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/zstd/LICENSE)
and provenance recorded by modern43.

[check.py](check.py) records **2,704 checks with zero unexpected results**
in [dictionary.log](dictionary.log). This includes policy and limit checks
as well as native comparisons.

* 162 offset/length pairs cover dictionary lengths 0–8, explicit distances
  1–9 and matches of 3 and 19 bytes. Seven more use truncated full
  dictionary prefixes. A one-byte history `61` at distance one produces
  `616161`. A two-byte history `6162` at distance two produces `616261`.
* Boundary, reuse, frame reset and long-offset cases exercise 465 explicit
  transitions, initial and updated repeat offsets, repeated tables, offsets
  into a 278,300-byte history and distances up to 4,294,967,292. A
  UINT32_MAX capacity succeeds on a three-byte result without reserving
  the announced amount.
* All 24 synthetic tag 7 and 64 table payloads from formats 0–5 and
  seven special controls decode correctly. Nineteen of these 31 require
  their 128-byte history. They reject missing history. In all 19 cases
  replacing it by an equal-length string of exclamation points succeeds
  with different bytes. The four `dict-byte` and `dict-replaced` controls
  also yield different inner results. This comparison bypasses any outer
  table checks and leaves those checks to the caller. Another 12 earlier
  dictionary blocks from Zstd43 succeed with history and reject without it.
* For the separately encoded history in dicttable44, decoding the block
  at offset 80, size 128 yields the original 128 history bytes. Those
  bytes produce the expected data at offset 0, size 52. Passing the
  encoded bytes directly as history yields an incorrect result, also
  accepted by the native codecs. This isolates the two codec calls and
  makes no claim about native Open or cache policy beyond that packet.
* Of 238 fresh encodings, 226 require history. Substituting an equally
  long wrong history rejects 112 with checksums and silently changes
  output on 114 without them. This illustrates why a zero frame ID
  alone cannot decide whether a dictionary is needed.
* [initial.log](initial.log) preserves a version split in the initial
  frame-reset control. A 128 KiB raw block with a 1 KiB advertised window
  is accepted by the 1.5.6 one-shot decoder and rejected by 1.6.0. The
  final test uses a 128 KiB window for the reset matrix and separately
  requires the original divergent outcomes in `version-split`.

The full [replay](replay.log) reproduces modern43's 1,331 core checks
including its 14 legacy exclusions. Its additional 6,573 controls retain
**350 damaged Huffman cases** rejected by strict Rust termination but
accepted by the unmodified accelerated native path. All 6,573 agree with
the strict fallback. Both the entire mutation ledger and 160 generated
predefined states compare byte for byte with modern43. The Linux
[round-trip run](roundtrip.log) repeats the build and comparisons after
reversing and reapplying the source patch. This is bounded offline evidence,
without full malformed-input parity or a binary-equivalence claim.

## Replay

Use the repository root, the pinned #115 ELF, Python 3.12, Capstone 5.0.7
and `patch`. If later work extends the source, point `CODEC_ROOT` at the
restored rawdict44 source paths. With a full rawdict44 snapshot at the
repository root no extra environment variable is needed.

```sh
p=research/work-items/RE-009-i3910-rawdict44
m=research/work-items/RE-009-i3910-modern43
z=research/work-items/RE-009-i3910-zstd43
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --proposal "${CODEC_ROOT:-.}" | cmp - "$p/offline.log"
w=$(mktemp -d)
python3 -B "$p/restore.py" "$w/prior" --source "${CODEC_ROOT:-.}"
python3 -B "$p/restore.py" "$w/roundtrip" --source "$w/prior" --forward
```

For fresh Linux x86-64 comparisons, use GCC/G++ 13.3.0, binutils 2.42,
Rust 1.95.0 and the same accelerated Huffman path as modern43. The
cached 1.5.6 crate and the offline 1.6.0 native target are described in
Zstd43. A previously built modern43 directory can supply the three native
oracles read-only. A fresh build can use the following commands.

```sh
cache=/absolute/path/to/local/cargo/registry/cache/index-directory
native=/absolute/path/to/existing/blocks41/native-target
nice -n 17 bash "$z/build.sh" "$cache/zstd-sys-2.0.13+zstd.1.5.6.crate" "$w/z156"
CODEC_ROOT="$w/prior" nice -n 17 bash "$m/build.sh" "$w/old" "$w/z156" \
  "$native"/debug/build/zstd-sys-*/out/libzstd.a
CODEC_ROOT="$w/roundtrip" nice -n 17 bash "$p/build.sh" "$w/current" "$w/z156" \
  "$native"/debug/build/zstd-sys-*/out/libzstd.a
nice -n 17 bash "$p/run.sh" "$w/current" "$w/old" >"$w/replay.log" 2>&1
cmp "$p/replay.log" "$w/replay.log"
```
