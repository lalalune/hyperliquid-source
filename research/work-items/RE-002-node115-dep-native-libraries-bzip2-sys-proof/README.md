# RE-002 #3929 · Four RocksDB bzip2 retry paths in node #115

Linux x86-64 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Only this packet changes.
The [caller study](../RE-002-node115-dep-vendored-crates-bzip2-sys-proof/)
left the zero-result edges open. The [dispatch study](../RE-002-node115-whole-dep-native-libraries-proof/)
established codec selection. This replay follows the zero edges back to the
same process calls and the stream-end edges to shared size computations.

## Observed control flow

| Caller | Process call | EAX zero | Retry destination | EAX four |
|---|---|---|---|---|
| BlobFileReader::UncompressBlobIfNeeded | 0x5db1a57 | 0x5db1c4e | 0x5db1a50 | 0x5db1b3d |
| same | 0x5db1d4e | 0x5db1df6 | 0x5db1d47 | 0x5db1b3d |
| UncompressBlockData | 0x616c58b | 0x616cbf0 | 0x616c584 | 0x616cb18 |
| same | 0x616cdfa | 0x616cef6 | 0x616cdf3 | 0x616cb18 |

The first path per caller calls through slots +0x98 and +0xa0 around memcpy.
The second calls array new, memcpy and array delete. Each straight-line path
loads the old 32-bit capacity, converts to double, multiplies by the same
binary64 1.2 at 0x4592c8 and truncates to an integer. The copy count in RDX
is the old capacity. There is no second test of available space on this edge.
The final two stores set next_out to new base plus old capacity and avail_out
to new capacity minus old capacity. Both jumps reload the saved stream pointer
before calling BZ2_bzDecompress. On four, each caller computes capacity minus
avail_out before calling BZ2_bzDecompressEnd.

The field interpretation follows compiler-checked bzlib.h offsets +24 and +32
from the stack stream at RBP−0xb0 (blob) or RBP−0xd0 (block). The matched
RocksDB util/compression.h lines 1000–1067 identify the virtual operations as
allocator allocation and deallocation. Concrete virtual targets, run-time
sizes, actual iterations and reachability for any live data remain unknown.

## Comparison and independent placements

[verify.py](verify.py) compiles both existing vendored RocksDB 8.1.1 translation
units separately with Ubuntu G++ 13.3.0. [offline.log](offline.log) retains
the flags, hashes, object and target hex for every selected range, field VAs,
ELF relocation kinds, symbols, placements, addends and control results.
Each caller contributes two process tests, two growth blocks and one shared
success block. The complete raw object text differs in 349/4389 blob bytes and
224/4113 block bytes. The fresh comparison resolves 29 differences in 352
blob bytes and 29 in 405 block bytes. The other 515 differences are outside
the selected ranges and receive no fresh placement claim.

* All 18 fields satisfy signed S + A − P with A = −4. Every other selected
  byte agrees directly. No masks or rewritten instructions. Four PC32 fields
  use the unique .rodata occurrence of the object constant. Eight PLT32
  imports use named JUMP_SLOT relocations and RIP-relative PLT jumps.
  Six PLT32 references use [C link](../RE-002-node115-bzip2-c-link/) symbol
  offsets with both complete callee bodies checked against the ELF.
* Caller bases come from [source link](../RE-002-node115-rocksdb-snappy-source-link/)
  and [text tail](../RE-002-node115-rocksdb-snappy-text-tail/). Their retained
  full linked bytes agree. Indexed .eh_frame records supply checked PC-relative
  starts and lengths. Capstone decodes from both caller starts. The four
  backedge corruptions change one displacement bit and fail the destination
  check. Ten independent first-field flips fail the relocation equation.
* An exploratory build with explicit -fno-omit-frame-pointer produced different
  blob and block lengths (4333 and 3771). The logged build uses compiler defaults
  for frame pointers. This does not identify the original flags.

The [inventory](../RE-002-node115-vendor-inventory/) and
[provenance](../RE-002-build-provenance/) agree on unversioned bzip2-sys/lib.rs.
The ELF contains one matching vendor suffix and no z_forks/bzip2-sys/ string.
The local librocksdb-sys 0.11.0+8.1.1 manifest allows optional bzip2-sys 0.1.
The replay uses the 0.1.13+1.0.8 bundled header and the checkout's vendored
codec headers. The [Rust panic location evidence](../RE-002-node115-bzip2-sort-error-link/)
still limits attribution. Neither exact wrapper version, target lockfile,
private patches nor original build route follows from the C ABI.
Both callers, callees and the merged constant are already registered.
No new ownership rows, bytes or gate changes proposed.

## Offline checks

Run from the repository root with Python, pyelftools, Capstone and G++ 13.
No captured or generated code executes. Rust 1.95.0 was available but the
selected translation units are C++. No dependency download or Cargo build.

```sh
p=research/work-items/RE-002-node115-dep-native-libraries-bzip2-sys-proof
python3 -B "$p/verify.py" > work/bz-replay.log
diff -u "$p/offline.log" work/bz-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify failed in verify_packets.py on the existing
src/exchange/src/perp_trade_limits.rs digest at the tested base. Before Boat
fast-forwarded from ad6844e07f14ab6dfd197ca8284240c0fc5a440e the same check
reported src/evm-rpc/src/handlers.rs. Neither file is changed here.
