# RE-002 #3929 · bzip2-sys caller and panic boundaries in node #115

Which stream options and failure paths connect RocksDB, libbzip2 and Rust?
Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout `0c37eee98081b1c3fe9656bb2b119c95d334ada4`.
All addresses below are link-time ELF VAs unless marked file offsets.
Only this packet changes. All 26 FDEs are existing windows, with zero proposed new bytes or gates.

## Replay

Run at repository root with Python 3, GCC 13 and binutils. [offline.log](offline.log)
records library versions, flags, input hashes, FDE coordinates, instruction bytes
and branch destinations. No target or compiled object runs.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-bzip2-sys-proof
python3 "$p/verify.py" > work/bzip2-replay.log
diff -u "$p/offline.log" work/bzip2-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree on an
unversioned vendor directory. File offset 0x4306b7 starts the unique
`z_vendor/bzip2-sys/lib.rs` suffix. The RELATIVE relocation at 0x64043a8
selects the full path. The callback loads that Location into RDX at 0x161dd15.
It gives line 74 column 5. The checkout's 0.1.13+1.0.8 wrapper has line 73.
The [existing Rust comparison](../RE-002-node115-bzip2-sort-error-link/README.md)
matches 0.1.12+1.0.8 and reports identical lib.rs across 0.1.10–12.
The 55-byte callback hash agrees with that packet.

The verifier scans every byte of .text for E8/E9 rel32 to the six public
stream entries and 0x161dcf0. All 34 candidates reconcile with actual
instruction boundaries, readelf FDEs and source relocation sites. It checks
the four caller bodies against [RocksDB source link](../RE-002-node115-rocksdb-snappy-source-link/)
and [text tail](../RE-002-node115-rocksdb-snappy-text-tail/) linked bytes and
their PLT32 records. It compares the [complete C link](../RE-002-node115-bzip2-c-link/)
to the ELF and checks individual FDE hashes. The following counts are static sites.

| RocksDB 8.1.1 caller | Entry | Init | Process | End |
| --- | --- | ---: | ---: | ---: |
| BlobFileBuilder::CompressBlobIfNeeded | 0x5e21b00 | 1 | 1 | 2 |
| CompressData | 0x60e40e0 | 1 | 1 | 1 |
| BlobFileReader::UncompressBlobIfNeeded | 0x5db0df0 | 1 | 2 | 3 |
| UncompressBlockData | 0x616c010 | 1 | 2 | 3 |

Both encoders pass ESI/EDX/ECX = 1/0/30 (100 KB, silent, work factor 30)
and action 2 (BZ_FINISH). Both compare EAX with 4 (BZ_STREAM_END).
Other results including 3 (BZ_FINISH_OK) fall through to cleanup without
a retry. Both decoder initializers pass 0/0. Each decoder has two process
sites with distinct zero branches, a common destination for 4 within that
caller, and immediate End cleanup for other results. See
`src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/util/compression.h`
lines 938–1067 for the source interpretation. The verifier checks the
straight-line argument writes and local return branches, including branch
targets on instruction boundaries.

## Fresh source comparison

The licensed C inputs are under `src/node115-db/vendor/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8`
(see LICENSE there, wrapper VCS metadata f5f9d090d8a43b789ab9484ec1f78a46be076e62).
The wrapper build.rs bundled route defines BZ_NO_STDIO and _FILE_OFFSET_BITS=64.
The verifier builds five assertion-bearing units with those defines and checks
all six callback-bearing object sections against prior unlinked hashes.
The alternative blocksort build without BZ_NO_STDIO references
`BZ2_bz__AssertH__fail` instead of the Rust symbol.

For each PLT32 reference to bz_internal_error the comparison spans the
last EDI definition through the transfer. Apply S + A − P with S = 0x161dcf0,
A = −4 and P the displacement VA. Across 15 sites **240/300** bytes agree
before relocation and **300/300** after, with no masks. Each in-memory
corruption flips the low immediate bit while retaining the correct destination.
The same checker rejects all 15 for wrong EDI.

| Source | Observed error IDs | Source IDs without a callback relocation |
| --- | --- | --- |
| blocksort.c | 1001–1007 | none |
| huffman.c | 2002 | 2001 |
| compress.c | 3001, 3004–3007 | 3002, 3003 |
| decompress.c | 4001, 4002 | none |
| bzlib.c | none | 6001 |

13 transfers are calls. The other two are tail jumps at 0x6315ead (1005)
and 0x6317f27 (1003). The 4002 setup immediately follows the 4001 call.
The callback ends in a panic call with no return instruction. Counting the
4002 site does not establish a returning path from 4001.

## Inference and limits

These sites support the bundled-style no-stdio ABI. They cannot distinguish
an equivalent external archive or local fork. The vendored RocksDB Cargo
manifest allows optional bzip2-sys 0.1. Exact wrapper revision, target lock,
feature selection and private edits remain unknown. No extra relocation
remains for the 34 selected edges. Other link inputs rely on earlier packets.
Indirect callers, alternate CFG entries, error reachability and live codec
selection remain untested. A next check would trace the decoder zero-result
branches through buffer growth and re-entry.
