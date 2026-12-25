# RE-009 #3910 · Read and verify compressed SST data blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only static analysis of the artifact. All dynamic cases use independently
built source with synthetic inputs.

## Checked read

[The Rust reader](../../../src/node115-db/src/block_reader/block_contents.rs)
offers three different operations. The caller supplies a block handle.

* `read_block_contents` returns unverified bytes and the stored trailer.
  Plain and Snappy work in isolation. The other supported codecs require
  a complete footer. This method assumes no external dictionary.
* `read_checked_block_contents` reads the footer and verifies the frame
  before decoding. It requires the same no-dictionary condition. This
  is useful for a frame paired with the file suffix, or an index block.
* `read_table_data_block` uses a complete table. For tags 4, 5, 7 and 64
  it verifies the metaindex and resolves `rocksdb.compression_dict`.
  An exact key with a malformed handle fails. A missing key or 0:0
  handle has no history. The [lookup](../../../src/node115-db/src/block_reader/block_contents/dictionary.rs)
  borrows entries with restart interval one, checks order and framing,
  requires distinct extents and checks the dictionary's own trailer.
  It rejects compressed dictionaries. [A cache experiment](../RE-009-i3910-dicttable44/)
  observed two different interpretations for such a block.

The verification order follows the stored-block check at `0x61596a8`
and dispatch through `0x6158797` and `0x616c010`. A type-zero checksum
provides no integrity. The handle read does not validate the index,
properties or unrelated data. The memory limit applies to the decoded
payload and size hint. Decoder workspace is separate. The ordinary
[writer options](../RE-009-i3910-option-audit/) still select Snappy.

| Tags | Behavior and evidence |
| --- | --- |
| 0, 1 | Borrow plain data or decode a raw Snappy frame. |
| 2 | [Z_SOLO](../RE-009-i3910-zlib43/) refuses the two null allocation callbacks before inflation on both version routes. The Rust status is `InvalidZlib`. |
| 3 | [BZip2](../RE-009-i3910-bzip43/) checks block and stream CRCs. Expansion beyond an initial capacity of 0 to 4 fails instead of repeating a zero-growth step. |
| 4, 5 | [LZ4 and LZ4HC](../RE-009-i3910-lzdict44/) can take a match across the boundary between external history and current output. |
| 7, 64 | [Modern Zstd](../RE-009-i3910-modern43/) supports concatenation, skippable frames, [raw content](../RE-009-i3910-rawdict44/) and [trained dictionaries](../RE-009-i3910-zdtrained44/). |

A trained Zstd dictionary supplies its ID, a Huffman tree, three sequence
tables in offset, match-length and literal-length order, and three initial
distances. Only its remaining bytes are history. Each frame starts again
from that state. An ID of zero allows the absence of an ID in the frame.
It does not establish the absence of history. In 24 dictionary-bearing
SSTs a substituted history of the same length returned different data
without a codec error. A valid new checksum on a replacement can also pass.
No authenticated production checkpoint is asserted here.

The accelerated native Zstd implementation accepted 350 damaged Huffman
inputs refused by both the strict native fallback and this Rust decoder.
[Both results](../RE-009-i3910-modern43/) remain in the evidence.
Legacy Zstd generations and malformed-input equivalence remain open in
this snapshot. No compiler or component identity is claimed.

## Linux results and replay

The [dispatch tests](../../../src/node115-db/tests/sst_codec_dispatch.rs)
check 36 frames from the six native tag and six footer-version combinations
and 144 damage controls. The [table tests](../../../src/node115-db/tests/sst_dictionary_reader.rs)
exercise 48 complete tables with or without raw history, 52 corruption and
lookup controls, seven special checksum cases, one compressed dictionary
probe, 24 finalized or trained tables and 37 native entropy, ID, distance
and corruption cases. They also check overlap, truncation and error priority.
The native records are in the linked codec studies.

The [focused run](focus.log) passed ten tests. The [complete crate](full.log)
passed 223 including those ten with no failures or ignored tests. The
[Linux receipt](linux.log) records the toolchain and SHA-256 of the
[2,420 staged inputs](INPUTS.sha256), including vendored dependencies.
Checkout and target-directory prefixes were shortened and trailing blanks
removed. The five shlex warnings are present in both logs.

Adding trained support blocked comparison against the pinned
[raw](raw-before.log) and [dictionary-free](modern-before.log) source
records. Neither verifier accepts a different decoder. [The replay](verify.py)
reverses only the [three-file change](trained.patch) in a fresh directory
and requires the earlier hashes, the existing second reversal and both
original checks. The [replay log](replay.log) includes the version grids.

From the repository root with Rust 1.95.0, Capstone, pyelftools and the
verified ELF available, run the following with a fresh Cargo target.

```sh
p=research/work-items/RE-009-i3910-sst44
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
export CARGO_TARGET_DIR="$(mktemp -d)" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1 \
  --test sst_codec_dispatch --test sst_dictionary_reader -- --test-threads=1
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1 -- --test-threads=1
```
