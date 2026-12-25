# RE-002 #3929 · LZ4 feature selection at RocksDB CompressData on #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `3ec973d625a1aced38545d4d46000651ed099323`. Worker local23-lz4-sys.
The question is whether the independent tree's LZ4 selection and native
implementation can both explain the compression dispatch in #115.

## Provenance and scope

The default locked src/hl-node graph reaches node115-rocksdb-checkpoint
(rocksdb-checkpoint/kv.rs uses rocksdb::DB::open), rocksdb 0.21.0 default
features, librocksdb-sys 0.11.0+8.1.1 and its optional lz4-sys 1.9 requirement.
The root patch selects src/node115-db/vendor/lz4-sys-1.11.1+lz4-1.10.0
(VCS metadata 5f52707d2e9b3c7f6a1a3e95180c00e7a6204d21, cc 1.13.0,
libc 0.2.191). librocksdb-sys/src/lib.rs links lz4_sys under cfg(lz4 feature).
Its build.rs defines LZ4 and takes DEP_LZ4_INCLUDE. The LZ4 build script
uses level 3 on lz4, lz4frame, lz4hc and xxhash C units. The replay compiles
only lz4.c and the actual block_based_table_builder.cc twice with explicit
Linux flags recorded in offline.log. It uses the checked-in headers directly.
The VCS field alone cannot exclude local edits. Neither
RE-002-node115-vendor-inventory/inventory.json nor
RE-002-build-provenance/provenance-115.json supplies a native lz4-sys pin.
There is no inferred Rust DB::open to compression runtime trace here.

## Observations

* The seed catalogue yielded no LZ4 lead. The current code and data owners
  already cover 0x60e40e0, 0x62e5cd0 and table 0x979c00. The replay reads
  the actual FDE PC, range and CIE fields at 0x1014c40 and 0x102a7c4
  from the indexed addresses. The enabled 1,608-byte object matches the
  unlinked hash in [the earlier source link](../RE-002-node115-rocksdb-snappy-source-link/).
  The disabled object changes only the build definition by omitting -DLZ4=1.
  It has 1,091 bytes, 1,039 differences over the common span, zero LZ4
  imports in this function and an explicit false path for tags 4 and 5.
* The enabled build has 158 raw differing offsets inside 51 four-byte
  relocations. For 11 PLT32 calls and one PC32 table reference the verifier
  compares S + A - P directly with signed target fields. It uses the
  [earlier 1.9.4 source placement](../RE-002-node115-lz4-source-link/)
  after checking peer body hashes, plus the unique 45-byte local
  compressBound match. The 48 checked bytes account for 37 differences.
  The remaining 121 differences in 39 unrelated fields are left unresolved
  by this replay. No operand patching. The eight table PC32 records
  independently predict the case offsets given the registered table base
  from [RocksDB rodata](../RE-001-node115-rocksdb-rodata/).
* The selector byte at CompressionInfo+0x18 indexes signed deltas. Tag
  4 enters 0x60e4400 and 5 enters 0x60e44b8, consistent with
  include/rocksdb/compression_type.h. For tag 4, nonzero upper length bits
  bypass all calls. Format 2 encodes and appends a varint, otherwise the
  code reserves eight bytes and stores the length. After sizing and stream
  creation, [info+0x10] selects the dictionary record. Its +0x10 size
  gates the +8 pointer load and call at 0x60e46a7. Both paths converge at
  0x60e446c. The output pointer advances by the header length, r8d receives
  the bound and r9d receives acceleration 1. The compressor result survives
  freeStream in ebx. Zero returns false, nonzero resizes to header plus
  result and returns true. This agrees with util/compression.h LZ4_Compress.
  The eight traces choose branch outcomes explicitly, assuming ordinary
  string operations and intact stack guard. They check CFG edges and call
  sequences without emulating data or executing captured code.
* E8 scans find two dictionary call candidates including 0x5e224ef in
  BlobFileBuilder. Only the CompressData path is traced. Unlike the
  previously studied decode setter, this is the compression-side loader.
  The current vendored LZ4_loadDict sets ecx to fast mode and tail jumps
  through PLT32 to LZ4_loadDict_internal. #115 saves registers and performs
  the load in its 182-byte body. Offsets 4–6 disagree before the only
  relocation at +7 in the 11-byte wrapper. Linking that field cannot fix
  this mismatch. The helper object is logged unlinked.

## Interpretation and limits

The caller supports enabled LZ4 and is insensitive here to substituting
the current headers for the prior build inputs. It cannot identify a unique
Cargo version, private fork or original flags. The native wrapper rejects
the tested 1.10.0 build even though compressBound agrees. The earlier
1.9.4 match remains compatible. No new registerable byte ranges or gates.
The packet contains only this explanation, verifier, raw comparison and
control log, applicable license notices and manifest.

## Evidence

Change types: non-ui

Test results: Ubuntu GCC/G++ 13.3.0, Rust/Cargo +1.95.0, Python 3 with
Capstone and pyelftools. Baseline make doctor passed. The first make verify
timed out during packet verification. The longer rerun passed 17,404
manifests. A standalone cargo tree --offline --locked on the checkpoint
subcrate required lock changes. The actual hl-node root passed locked and
offline with no edits. A scratch disabled-build command initially mangled
the TU path and was corrected before comparison. Run from the checkout root.

```sh
P=research/work-items/RE-002-node115-local23-lz4-sys-proof
python3 "$P/verify.py" > work/local23-lz4-replay.log
cmp "$P/offline.log" work/local23-lz4-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the paired feature builds distinguish caller compatibility
from native identity. Single-bit changes in copies of the actual acceleration
immediate and dictionary call displacement must fail their respective checks.

Runtime logs: [offline.log](offline.log) records static comparisons only.
