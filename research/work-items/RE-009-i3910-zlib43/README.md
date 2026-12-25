# RE-009 #3910 · The tag 2 zlib reader returns corruption before inflation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The executable was read as data only. All runtime tests used public libraries
and freshly generated tables.

**Finding.** When the block-based table reader requests decompression of
a tag 2 payload, RocksDB advertises zlib support. An invalid current-format
length fails during parsing. All other inputs reach `inflateInit2_` with
zero allocator callbacks. The linked zlib returns `Z_STREAM_ERROR` there.
Both paths produce `Corruption: Corrupted compressed block contents: Zlib`.
No block output buffer, preset dictionary or compressed stream is consumed by
the inflater. A valid checksum does not make the block readable.

For an offline reader that has already validated the handle, trailer and
block-based footer, the equivalent dispatch is simply

```rust
// RocksDB clears zalloc and zfree. The #115 Z_SOLO initializer rejects them.
2 => return Err(ContentsError::InvalidZlib),
```

This decision precedes any expanded-size check, even if the caller's limit
is zero. A reader lacking a recognized footer can retain its existing
unsupported-method fallback. Check the stored checksum first when verification
is requested. The separate unverified contents API need not validate checksums.
No production files, dependencies, compression defaults or registry rows
are changed by this packet.

## Proof against the executable

[verify.py](verify.py) authenticates #115 and reruns the [Storage ingress,
receiver and dispatch checks](../RE-009-i3910-blocks41/) across 37 previously
matched native FDEs and 50 call sites. [records.json](records.json) records
the disassembly, addresses, compiler origins, comparisons and control counts.

| Fresh compiler output | Entry | Full FDE bytes | Applied fields |
| --- | --- | ---: | ---: |
| `UncompressSerializedBlock.bin` | `0x616d030` | 73 | 2 |
| `UncompressBlockData.bin` | `0x616c010` | 4,113 | 68 |
| `solo/initializer.bin` for `inflateInit2_` | `0x6305810` | 302 | 1 |

All 4,488 unlinked bytes match the corresponding source-object hashes before
placement. The verifier uses the [RocksDB 8.1.1](../RE-002-node115-rocksdb-snappy-source-link/)
and [zlib 1.3.1](../RE-002-node115-zlib-source-link/) symbol placements to
apply each PC-relative relocation. Each resulting complete body equals its
#115 FDE with zero masks. Perturbing any one of the 71 fields breaks the
comparison. The two tag 2 table entries also have separate shifted controls.
The matching zlib archive has SHA-256
`f0e5c97539d8776688bdd5a76ce94343d039145320c9c27cff0299cd3befbf8a`.
Recompiling those same C files without `Z_SOLO` produces a 359-byte
initializer, incompatible with the 302-byte FDE.

### Framing and the two exits

* With checksum verification enabled, `0x61596a8` calls `VerifyBlockChecksum`.
  `0x615976d` rejoins on success. A failure carries the checksum status.
  Under the decompression guard, `0x6158797` calls `0x616d030`, which passes
  the information, payload, handle length and footer version to `0x616c010`.
  The tag is at `UncompressionInfo+0x10`. This is conditional on a table and
  a read requiring decompression as detailed in [blocks41](../RE-009-i3910-blocks41/).
* `0x616c09d` and the unsigned branch at `0x616c0a9` select between two
  signed relative tables. Tag 2 occupies `0x97ba68` or `0x97bb6c`.
  Footer 0 or 1 enters `0x616c5d3` with no size prefix. The initial hint
  is `min(((5*n) & ~4095) + 4096, UINT32_MAX)` for ordinary payload lengths.
  Multiplication and addition are native unsigned 64-bit operations.
  Even a page multiple advances to the next page.
* Footer 2 through 5 enters `0x616c947`. A first byte below 128 takes
  `0x616cd40`. Otherwise `0x616c98e` calls `GetVarint32PtrFallback` at
  `0x61bd4f0`. The fifth byte can lose high payload bits in u32 arithmetic.
  Empty, truncated and fifth-continuation prefixes take `0x616c9b1` to
  `0x616cad3` and `0x616c42b`. A parsed prefix advances the input pointer
  and subtracts bytes consumed at `0x616c9b7`. Both valid encodings join
  the legacy path at `0x616c5fc`.
* `0x616c5fc` forms `rbp-0xd0`. The code clears EAX, loads ECX with 14,
  saves the pointer in R10 and clears 14 qwords with `rep stosq` at
  `0x616c620`. It restores RDI and calls `inflateInit2_` at `0x616c62b`
  with a 112-byte zero stream, window bits −14 (raw DEFLATE), version
  `1.3.1` at `0x433f30` and structure size 112. This confirms the earlier
  [ABI observation](../RE-002-node115-zlib-init-callers/) and resolves its
  previously untested return path.
* The non-null stream, version and size checks pass. `0x6305841` loads
  `zalloc` at +64. `0x6305845` only clears the message at +48.
  `0x630584d` and `0x6305850` take the zero branch to `0x6305930`.
  A supplied allocator with absent `zfree` at +72 would fail at `0x630585b`
  too. `0x6305930` sets EBP to −2, `0x63058ff` moves it to EAX and
  `0x6305903` returns. See `libz-sys-1.1.22/build.rs` and
  `src/zlib/inflate.c` lines 188–202 in the pinned archive. The public
  source defines `Z_SOLO` for this build without libc support.
* `0x616c632` takes the nonzero branch to `0x616c41f`. Tag 2 compares
  below 7 and unequal to 6, reaching `0x616c33b` through `0x616cf99`.
  `0x616c34c` resolves `Zlib` at `0x4451eb`. ESI receives status code 2
  at `0x616c368`. The 35-byte message at `0x95ab50` and the method name
  are passed to `0x61cf670`, whose `0x61cf695` stores SIL. The prefix
  failure joins this same decision. Unsupported-method status 3 is separate.

### What the success continuation would do

The source at `rocksdb/util/compression.h` lines 834–933 and the disassembly
agree. Only a successful initializer could reach `0x616c638`, optionally
`inflateSetDictionary` at `0x616c88b`, then either output allocator path.
`0x616c6a4` and `0x616ccda` pass `Z_SYNC_FLUSH` (2). `Z_OK` would grow the
u32 capacity by `max(10, old/5)` in either format, copy the old region and
retry. `Z_STREAM_END` would use `capacity - avail_out` at `0x616cafd`, call
`inflateEnd` and publish the actual length at `0x616c1f7`. Other inflate
statuses clean up and fail. These paths are unreachable here. The hosted
control demonstrates growth from 0 to 10 and 1 to 11, output shorter than
a declared 50, acceptance of trailing input and the legacy 4,096, 8,192 and
24,576 allocations for payloads of 819, 820 and 4,096 bytes respectively.
Those are controls for interpreting the code, with no decoder credit.

## Offline tests

[native.sh](native.sh) builds the two configurations from the same locally
cached licensed archive. It builds `table/format.cc` directly against that
1.3.1 header. Those objects take precedence over the existing RocksDB archive.
Other library code uses the same vendored native archives as blocks41,
including the existing 8.1.1 build, whose unrelated units used 1.4 headers.
The two runs link the identical application and reader objects. Only the
zlib build changes. No zlib 1.4 library is linked. The extra BZip2 archive
satisfies unused references. License texts for the compiled slices are
[the RocksDB license](../RE-002-node115-rocksdb-snappy-source-link/ROCKSDB-LICENSE),
[the LevelDB terms](../RE-002-node115-rocksdb-snappy-source-link/LEVELDB-LICENSE)
and [the zlib license](../RE-002-node115-zlib-source-link/ZLIB-LICENSE).

[reference.cc](reference.cc) creates synthetic SSTs using the public producer
from blocks41. The hosted writer supplies valid compressed files. Each
[fixture](expected.txt) contains the format version, tag 2, exact frame
including trailer, footer and logical bytes from its plain counterpart.
There are six plain/compressed pairs, each with one data block. Their
indexes are explicitly uncompressed to isolate data reads. A thirteenth
format-0 table retains index compression. Its index trailer is 2 and
`SstFileReader::Open` already fails in the matching build. This reproduced
the initial failed attempt to read a default-index fixture.

| Observation per build | Matching `Z_SOLO` | Hosted control |
| --- | --- | --- |
| Advertised zlib support | true | true |
| No callbacks, allocator only or free only | −2 in all three cases | all decode `ABC` |
| Both callbacks | decodes `ABC` | decodes `ABC` |
| Six plain point reads | all pass | all pass |
| Six valid tag 2 reads, verification on and off | 12 zlib errors | 12 pass |
| Six damaged checksums, verification on | 6 checksum errors | 6 checksum errors |
| Same damage, verification off | 6 zlib errors | 6 pass |
| Bad prefix and bad checksum, versions 2–5 | 4 checksum errors | 4 checksum errors |
| Repair checksum only | 4 prefix errors | 4 prefix errors |

[Unwrapped](solo/native.txt) and [traced](solo/trace.txt) outcomes agree,
as do the [hosted](hosted/native.txt) and [traced hosted](hosted/trace.txt)
controls. Tracing checks the incoming zero stream, arguments, real return
codes and downstream calls. Across the matching trace there are 41
initializations, zero dictionary calls, zero inflations and zero calls to
`inflateEnd`. The 25 direct calls check the custom output allocator and
an unchanged sentinel. A maximum u32 hint still makes no allocation. The
hosted build omits that large-allocation case. Its 40 initializations lead
to 43 inflate calls, one dictionary call and 40 cleanup calls. Explicit
callback tests are separate from these trace counts. None of this establishes
a node writer choice, a particular checkpoint's contents, arbitrary codec
support, full DB equivalence or a new coverage milestone.

## Replay

From the repository root with #115 materialized, Python 3.12 and Capstone
5.0.7, compare [offline.log](offline.log) to the static replay.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-zlib43
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
```

For the [Linux replay](replay.log) use GCC/G++ 13.3.0, binutils, the local
`libz-sys-1.1.22.crate` and the [existing native build](../RE-009-i3910-blocks41/#replay).
The archive digest is checked before extraction. The comparison was run on
an existing Boat worker with one CPU, nice 17. The native generation and
repeat had identical [build logs](native.log).

```bash
p=research/work-items/RE-009-i3910-zlib43
scratch=$(mktemp -d)
native=/absolute/path/to/native-target
crate=/absolute/path/to/libz-sys-1.1.22.crate
bash "$p/native.sh" "$native" "$scratch/output" "$crate" | cmp - "$p/native.log"
python3 -B "$p/verify.py" --objects "$scratch/output" | cmp - "$p/offline.log"
```
