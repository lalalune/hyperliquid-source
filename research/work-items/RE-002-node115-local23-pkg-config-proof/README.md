# RE-002 #3929 · pkg-config and the bzip2 consumer unwind paths

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates, storage consumer. Assigned base
`09bf261800fdc7f994a4165cc7a2968f48cd5aab`. The checkout advanced to
`ab5ab1cd752a69267468105365b65860bedcd530` during analysis. Git diff between
those revisions was empty for all replay inputs.

## Build attribution

Under `src/node115-db/vendor`, the MIT/Apache-2.0 package
`pkg-config-0.3.34/Cargo.toml` supplies a build helper. Its src/lib.rs
Config::probe parses library flags and queries --modversion. The
bzip2-sys 0.1.13+1.0.8 manifest declares the helper as a build dependency
with requirement 0.3.9. On Linux the enabled wrapper's build.rs can return
after probing bzip2 successfully. Its static feature bypasses the probe
and the fallback compiles bundled C with BZ_NO_STDIO. The vendored
librocksdb-sys 0.11.0+8.1.1 default static feature forwards static to
bzip2-sys when enabled. Its own optional pkg-config edge serves io-uring.
These conditional source relationships establish neither feature activation
nor the original provider. The target cannot be assigned pkg-config 0.3.31,
0.3.33 or 0.3.34 from these findings.

## Evidence

The [retry study](../RE-002-node115-dep-native-libraries-bzip2-sys-proof/)
identified the ordinary growth edges. This replay follows their exception
tables to the previous output buffer's deleter. All coordinates are ELF VAs.
The [C link](../RE-002-node115-bzip2-c-link/) supplies the symbol mapping.
Direct slice comparison and SHA-256 checks agree for all 4,060 decoder
and 141 End bytes without masks. No catalogue difference list is used.

| RocksDB caller | LSDA | Two decoder calls and virtual retry → pad → guard | Array retry → pad → body | Deleter |
|---|---|---|---|---|
| BlobFileReader::UncompressBlobIfNeeded | 0x40b09d | 0x5db1a57, 0x5db1d4e, 0x5db1c7d → 0x5db1ee5 → 0x5db0d7f | 0x5db1e1e → 0x5db1f09 → 0x5db0d8d | 0x5db06f8 |
| UncompressBlockData | 0x427802 | 0x616c58b, 0x616cdfa, 0x616cc27 → 0x616cfe5 → 0x616bfc7 | 0x616cf27 → 0x616d015 → 0x616bfd1 | 0x6167cb4 |

The verifier decodes header pairs, CIE encodings, FDE ranges and PC-relative
LSDA pointers directly. Both caller CIE references resolve through the
same personality relocation to __gxx_personality_v0. Each 34-byte decoder
row extends through the error-path End call. The two allocation rows per
caller span six and five bytes. All eight have nonzero landing offsets
and action zero, indicating cleanup. Each pad saves RAX in RBX and jumps
into a separate cold FDE. The guarded path skips the helper on null.
Array allocation enters the same cleanup body after the guard.

The cold body passes R12 (blob) or R14 (block) in RDI and the pointer
from RBP−0x138 or RBP−0xf8 in RSI. Each slot independently feeds memcpy
as the old source on both successful allocation paths. Both 28-byte
helpers dispatch through vtable offset +0xa0 for a non-null allocator,
otherwise tail-call _ZdaPv for a non-null buffer. PLT jumps resolve via
JUMP_SLOT relocations. This matches the output ownership in RocksDB
util/compression.h lines 1036–1058 and CustomDeleter in memory/memory_allocator.h
lines 15–38. The helper names and register roles are inferred from behavior.

## Offline replay

From repository root with Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7
(x86-64 Intel syntax), tested on macOS arm64. No compilation or target execution.

```sh
p=research/work-items/RE-002-node115-local23-pkg-config-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[offline.log](offline.log) records input hashes, raw FDEs, selected LSDA
rows, instructions and transfers. Four independent in-memory low-bit
flips in the allocation landing offsets preserve ULEB widths. Both virtual
mutations break the shared-pad relationship and both array mutations
fail the instruction-entry test. All four were rejected after parsing.

Static placement only. No new coverage or gate requested. Whether exceptions
occur, concrete allocator implementations and the original build graph remain
open. A build record identifying the actual bzip2 provider and probe invocation
would distinguish the remaining provider hypotheses.
