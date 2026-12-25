# RE-009 #3910 · Reading Zstd data blocks in Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. The captured ELF was
parsed offline. Only separately built public libraries ran on synthetic data.

**Tags 7 and 64 both use Zstd 1.5.6 with a RocksDB varint32 prefix for
every supported footer version 0 through 5.** The prefix gives the output
capacity. A frame without an internal content size works. Concatenated,
skippable and historical frames also work in the cases below. An SST can
supply a required dictionary even when the frame's dictionary ID is zero.
The outer checksum includes the tag.

This is conditional on reaching an existing compressed data block. The
[options audit](../RE-009-i3910-option-audit/native.log) records default
Snappy for Exchange, Rpc and EvmState. There is no evidence here of a live
Zstd checkpoint, an ordinary node writer choosing these tags, or observed
node behavior on malformed input. This packet makes no production change
and claims no additional registry, milestone or whole-ELF credit.

## Binding the reader and dictionary

[verify.py](verify.py) replays the [blocks41](../RE-009-i3910-blocks41/)
ingress, receiver and switch checks against the pinned node and prior
compiler evidence. A Storage pin at `0x2698f40` can reach `0x2a0d810`,
`rocksdb_get_pinned`, DBImpl, Version, TableCache and the block-based
reader. This requires the audited receiver and table type, a key requiring
the SST read, I/O permitted and successful file access. The table's
compression hint at Rep +0x244 reaches the fetcher at +0xc0. The byte
after the payload is loaded at `0x6158fb6` or `0x6159761`, the latter
subject to checksum success. A nonzero tag at +0x14d1 and the +0xc0 flag
guard the path. A cache hit or a plain block can bypass it.

* `BlockBasedTable::Open` calls `0x611ea20` at `0x61208de`. A nonempty
  dictionary handle at Rep +0x1d0 and +0x1d8 passes the `0x611f532` and
  `0x611f53c` tests. The create call at `0x611f594` goes to `0x61562e0`.
  The reader pointer is installed at Rep +0x1b0 at `0x611f5ed`.
* `0x61090ef–0x6109109` checks that pointer and data-block type.
  `0x6109170` calls `0x6155ff0`. This can return a retained dictionary or
  reach `0x6155d40` at `0x615619e`. Eager loading reaches the same reader
  at `0x61564fc`. Failure at `0x61091a5` skips the data read. See
  [the iterator](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/table/block_based/block_based_table_reader_impl.h#L63)
  and [the reader](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/table/block_based/uncompression_dict_reader.cc).
* `0x6155d97` and `0x6155dab` supply the shared empty dictionary and
  dictionary handle. `0x6155dbc` reaches `0x6113ec0`, whose direct file
  path calls `0x6100ea0`. The two flags at fetcher +0xc0 are zeroed
  (`0x6100fbc`, `0x6100fd8`). After the read, `0x610117d` reaches
  `0x612abb0`. This allocates 64 bytes through `_Znwm` and takes the
  original pointer and size into +0x30 and +0x38.
* The data iterator selects the returned dictionary in R9 at `0x61091ab`.
  An absent value falls back via `0x6109a50` to `GetEmptyDict`
  (`0x60fe6a0`). Without a reader, `0x61093b2` supplies the same
  `0x65001a0` object. Its length at +0x38 is set to zero at `0x60fe71a`.
  All six object references and seven guard references (`0x6500190`)
  across these three bodies resolve by source symbol and signed operand.
* At `0x61091fd` or `0x61093f9` the selected dictionary reaches
  `0x6108b70`. On the direct file route, R9 spills to `rbp-0xd8` at
  `0x6108bbd`, is pushed at `0x6108cc5`, and reaches `rsp+0x15b0` at
  `0x6100196`, then `rsp+0x148` at `0x610023a`. On the cache-fill route
  `0x6108bfa` branches to `0x6108e10` with R9 preserved for `0x6108e34`.
  `0x610806a`, `0x6108882` and `0x61088a1` transfer that pointer via
  `rbp-0x1650` to `rbp-0x1438`. Both fields are +0xd8 relative to the
  respective fetchers at `rsp+0x70` and `rbp-0x1510`.

## How the tags reach the codec

The `0x615872b` and `0x615873a` tests select tags 7 and 64. Both reach
`0x6158bf8` for the context cache singleton and `0x6158c11` for
`GetCachedZSTDUncompressData`. A successful `lock cmpxchg` at
`0x61c1e61` can borrow a slot, creating its decoder at `0x61c1e90` on
first use. The fallback allocates at `0x61c1eec` with slot index −1.
On the observed normal cleanup route `0x6158834` returns a borrowed slot
through `0x61c1f10` and `xchg`. For −1, `0x6158918` frees a non-null
temporary context.

At `0x6158742–0x6158797` the fetcher assembles the context, raw
dictionary (+0xd8) and tag into `UncompressionInfo` and passes the
payload without its trailer, its byte count and the footer version
(+8). `0x616d030` forwards these to `UncompressBlockData` at `0x616c010`.
The version comparison at `0x616c09d` selects one of two 65-entry tables.

| Footer | Signed table base | Entries selecting `0x616c0f0` |
| --- | --- | --- |
| 0, 1 | `0x97ba60` | 7, 64 |
| 2, 3, 4, 5 | `0x97bb64` | 7, 64 |

* A nonnegative first byte takes `0x616c116` to `0x616caa8`. Otherwise
  `0x616c137` calls `0x61bd4f0` for up to five bytes. A terminating fifth
  byte shifts in a 32-bit register, dropping excess high bits. A fifth
  continuation, missing input or premature end fails at `0x616c142`.
  Neither shortest encoding nor a separate fifth-byte high-nibble check
  is enforced. `83 00` and `83 80 80 80 10` both yield 3.
* Prefix failure reaches `0x616c41f`. For 7, `0x616c43a` calls
  `ZSTD_versionNumber` at `0x620dd50`. Its 10506 exceeds the 799
  threshold at `0x616c44d`. For 64, `0x616cfaa` jumps directly to the
  same `0x616c33b` branch. This constructs status 2 (Corruption) at
  `0x616c368` with the message `Corrupted compressed block contents`.
  The name table at `0x96d4f0` gives `ZSTD` and `ZSTDNotFinal`. The
  status 3 (NotSupported) branch at `0x616c486` is excluded for both.
* The unsigned capacity reaches allocator slot +0x98 at `0x616c17a` or
  `_Znam` at `0x616cd21`. The wrapper has no additional output cap in
  this path. At `0x616c1c6` the arguments are context +8, destination,
  capacity, input after the prefix, remaining size and raw dictionary
  pointer and length. `0x628dee0` supplies a null digested dictionary and
  calls `ZSTD_decompressMultiFrame` at `0x628deee`.
* **Error boundary.** `0x616c1cb` saves the codec's returned value.
  `0x616c1d4` tests the allocation pointer. With a non-null allocation,
  `0x616c1f7` publishes the saved value as the block size. The release
  wrapper has no equality check or `ZSTD_isError` branch here. See the
  [debug assertion](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/util/compression.h#L1390)
  and [block conversion](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/table/format.cc#L499).
  A codec failure therefore gives no basis to assert clean RocksDB
  Corruption status. The native tests classify such failures at the
  public codec boundary before consuming output. A safe reader must
  separately check codec success and output bounds.

## What the inner decoder accepts

The single-call decoder at `0x628cec0` iterates over complete frames.
On the raw-dictionary path `0x628d248` calls `0x628cc30` per modern frame.
`0x628ccd1` clears the context ID. A missing or empty dictionary needs
no further setup. Fewer than eight bytes or a first word different from
`0xec30a437` selects raw history. For a trained dictionary `0x628cd49`
sets the ID and `0x628cd4f` loads entropy tables. A nonzero frame ID must
match at `0x628b2dc`. A zero ID alone cannot establish that no history
is needed.

`0x628d026` calls the header decoder. For an explicit window descriptor
the limit at `0x628b200` is log 31. The one-shot tests with six bytes of
output accepted `af` and rejected `b0` (log 32). This header check
does not set the output allocation. The RocksDB prefix has already
supplied it. No lower application limit, behavior on exhaustion or
custom allocator identity is established for the node.

Raw, repeated and compressed blocks reach `memmove` at `0x628d0fd`,
`memset` at `0x628d29c` and `0x62aa0a0` at `0x628d432`. The check at
`0x628d47f` accepts an unknown content size or requires the actual
per-frame count to match. `0x628d499` gates the inner checksum. The
remaining capacity is updated before the next frame. A complete
skippable frame matches the mask at `0x628d120` and consumes eight
header bytes plus its declared length. Incomplete trailing input
reaches `0x628d22c`. An empty remainder ends the loop at `0x628dda5`
and returns the output pointer difference at `0x628dcd5`.

Legacy codec versions are independent of the footer version or trailer.
The dispatch at `0x628d170` recognizes `0x1eb52ffd` and
`0xfd2fb522–0xfd2fb527`. Two five-entry tables at `0x982e44` and
`0x982e58` cover versions 3 through 7. Versions 1 and 2 branch directly.
[records.json](records.json) binds all fourteen frame-size and decoder
calls. Versions 1–4 use the ordinary legacy decoder and 5–7 use the
legacy dictionary-aware decoder. `ZSTD_getFrameContentSize` at
`0x628db01` is in the legacy path. Modern frames have no such wrapper
prerequisite. The probes exercise one literal block for each historical
format and each format between two modern frames. They do not cover all
historical entropy encodings.

## Independent compilation and controls

[trace43.py](trace43.py) compares [prior source builds](../RE-002-node115-zstd-source-link/)
with full FDE extents and bytes. The previously checked ingress has 37
FDEs and 50 instruction checks. This slice has 51 FDEs (53,847 bytes)
and 59 selected direct calls. Ten FDEs and ten call sites overlap.
Four external stubs bind through the ELF PLT, JUMP_SLOT relocations
and dynamic symbol names. These are local call-path observations.

[objects43.py](objects43.py) reads only fresh x86-64 ET_REL files.
[objects.json](objects.json) records ten complete input text sections
(12,163 bytes), 150 code relocations and all 140 signed switch words.
The RocksDB 8.1.1 wrapper objects agree with both library headers.
Eight codec sections are from a fresh public 1.5.6 build with legacy
support enabled. The pinned codec is identified by its numeric version
and these sections. Identical wrapper objects alone cannot distinguish
it from 1.6.0 or identify the original Cargo package uniquely.

The static replay removes every source fixup from the prior linked
source section, requires the fresh prelink hash and full relocation
list, then checks each signed field against the prior placement and
all linked bytes against #115. The prior placements remain assumptions
of this test. This is no new blind address prediction. The two compiler
switch sections are recomputed from the fresh table addends. One-bit
changes to each selected direct displacement, code field, table word
and SST checkword fail, as do neighboring PLT entries and name slots.
The Python checks independently reconstruct plain values, parse the
prefix, frame header and footer handles and recompute the outer CRC32C
or XXH3 checkword. The narrow XXH3 calculation uses the vendored constants
and [upstream notice](XXHASH-NOTICE). The codec keeps its
[upstream license](../RE-002-node115-zstd-source-link/ZSTANDARD-LICENSE).

## Offline native results

The two Linux builds use the same six auxiliary archives as blocks41
with a separately compiled `table/format.cc`. The pinned executable
replaces the workspace Zstd library with 1.5.6. The other executable uses
the workspace 1.6.0. Both passed the following comparisons in two clean
runs on one low-priority CPU. [native.log](logs/native.log) records the
toolchain, library, script, section and result hashes. [replay.log](logs/replay.log)
records the byte comparisons of repeat runs. [recheck.log](logs/recheck.log)
compares the five full compiler objects and six native result files.
The complete logs and files matched across repeat runs. Results are
synthetic, independent of any chain data.

* Per build, six uncompressed controls, twelve compressed SSTs and
  twelve dictionary SSTs were created. Each has one data block with
  two entries. Index compression is disabled to isolate the data block.
  Each was reopened under the default Snappy setting and both keys were
  read. Each SST passed `VerifyChecksum`. The 24 compressed tables then
  passed 48 additional traced point reads with checksum verification
  and cache fill disabled. Each codec also passed the same
  [48 point reads](logs/cross.log) on the other codec's tables.
* The raw wrapper decoded every compressed payload through both aliases
  (48 invocations per build). Replacing the stored tag with the alias or
  Snappy without changing the outer checksum failed verification in
  every case. All 12 sampled dictionary blocks required their 128 bytes
  of history. Removing them produced codec error 20.
* [cases.txt](cases.txt) includes 55 named cases, identical for both
  builds. Thirty-two successes and three prefix rejections reached
  `UncompressSerializedBlock` under both tags and all six footer versions
  (420 calls). A capacity of 9 for three actual bytes returned three.
  A zero-length body after a zero prefix returned zero. The explicit
  test guard accepted 1 MiB and stopped the 1 MiB + 1 and `UINT32_MAX`
  declarations before allocation. That guard belongs to the harness.
* Eighteen codec failures were classified with `ZSTD_isError` and
  `ZSTD_getErrorCode`. The 24-size matrix generated four streams per
  size, varying content-size presence and checksum. All 1,152 wrapper
  reads per build returned the expected 92,878,848 logical bytes in
  total. For all 92 nonempty streams a destination one byte smaller
  failed at the codec boundary.

| Public codec error | Examples observed in the named probes |
| --- | --- |
| 10 | bad frame marker |
| 16 | window log 32 |
| 20 | required raw dictionary absent, wrong declared frame size |
| 22 | raw dictionary changed on a checksummed frame, inner checksum changed |
| 32 | trained dictionary missing or wrong ID |
| 70 | destination too small, zero capacity or insufficient room for a second frame |
| 72 | truncated body or skip, trailing input, plain, Snappy and LZ4 inputs |

`expected.txt` contains twelve `sst VERSION TAG FRAMEHEX FOOTERHEX PLAINHEX`
lines. FRAMEHEX includes the prefix, complete inner frame, tag and
four-byte checkword. PLAINHEX is the logical uncompressed block without
a trailer. The `dictionary` rows in `cases.txt` replace PLAINHEX with
the dictionary and append the result, error and equality flag without
that history. `point` rows give version, tag, dictionary flag, key
index, capacity, dictionary length and inner length. `case` rows give
name, prefixed input, dictionary, parsed capacity, outcome, codec error,
output and wrapper call count. A dash denotes an empty byte string
or unparsed capacity. `sizes` rows list size, streams and calls.

Two rejected development attempts are retained. An initial harness
name collided with `rocksdb::Trace` ([compiler diagnostics](logs/trace-failure.log),
temporary directory prefix removed). The final harness uses `CodecTrace`.
An initial hand count expected 14 references to the empty dictionary
and its guard ([failure](logs/guard-count.log)). Enumerating source
relocations gives seven guards and six object references. The final
test checks both counts separately and preserves the exact sites.

## Replay

From the repository root with the pinned artifact materialized and
Python 3.12, Capstone 5.0.7 and pyelftools 0.33 available, run

```sh
p=research/work-items/RE-009-i3910-zstd43
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/sources.sha256"
python3 -B "$p/verify.py"
```

The default run compares [records.json](records.json) and the retained
native evidence. [offline.log](logs/offline.log) is its output. To also
recreate the native results on Linux x86-64, use GCC and G++ 13.3.0,
binutils 2.42, system `libbz2.a` and local Cargo sources. The two
archive paths must point at the cached `.crate` files whose SHA-256
values are checked in [build.sh](build.sh) and [cases.sh](cases.sh).
The old libz source supplies the zlib header for the pinned wrapper
compilation. An existing isolated blocks41 Cargo target can be reused
read-only by setting `native` to its path and skipping the Cargo step.
Use an absent output directory for each run.

```sh
w=$(mktemp -d)
native="$w/native"
cache=/absolute/path/to/cargo/registry/cache/index-directory
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
nice -n 17 bash "$p/native.sh" "$native" "$w/paired" \
  "$cache/zstd-sys-2.0.13+zstd.1.5.6.crate" "$cache/libz-sys-1.1.22.crate"
python3 -B "$p/objects43.py" "$w/paired"
python3 -B "$p/verify.py" --native "$w/paired"
```

The optional comparison requires the ten selected compiler sections
and all six results. It reports whole-object differences separately.
The harness has no network or node invocation. SSTs, executables and
object files stay in the temporary directory. Neither whole-node builds
nor complete library identity are established by these tests.
