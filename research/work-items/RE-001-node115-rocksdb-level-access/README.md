# RE-001 · Signed level selection in RocksDB

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906),
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Which negative level selects a scan?

In DBImpl::ReFitLevel at 0x5decc70 the level being moved arrives in
ECX. The requested destination arrives in R8D. Both are signed 32-bit
quantities and they have different roles.

* The destination is compared to the column family's level count at
  +0x650. The signed branch at 0x5deccae skips the error path with the
  37-byte diagnostic at 0x959740 when the destination is below that limit.
* The source is saved at RBP-0x7c4. The source's file range is tested for
  emptiness at 0x5dece7d, followed by the refit-in-progress flag at
  +0x1688. Either can bypass the scan. After these gates the sign of the
  saved destination in R15D controls the branch at 0x5decebe.
* A negative destination selects the only direct call to
  FindMinimumEmptyLevelFitting at 0x5ded3c7. ECX is reloaded with the
  **source** level. EAX becomes the proposed destination. Both routes
  meet at 0x5decec4 to compare that destination with the original source.

The [original scan](../RE-001-downward-group-scan-115/) walks positive
levels below the source. At each empty candidate it compares the
candidate's byte limit with the **original** source file total. The
branch at 0x5d52c1d stops on unsigned less-than. Equality fits.

## Addresses and data

The [header assertions](layout.cc) use the pinned librocksdb-sys
0.11.0+8.1.1 package from the [existing lock](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.lock),
under the [RocksDB license](../RE-002-node115-rocksdb-snappy-source-link/ROCKSDB-LICENSE).
They confirm the path from ColumnFamilyData +0x30 through Version
+0x40 to VersionStorageInfo. The level limit vector starts at +0x18
and its files pointer is at +0xa98. Group entries use three qwords.
The size read in each FileMetaData is at +0x10. Removing NDEBUG moves
the mutex and refit flag and fails the layout check.

The [replay](verify.py) searches all of .text for direct calls and jumps
to the scan, the two level accessors and TotalFileSize. It checks
decoded instruction boundaries, destinations and complete FDE bytes
against the [source link](../RE-002-node115-rocksdb-snappy-source-link/),
[remaining functions](../RE-002-node115-rocksdb-snappy-text-tail/) and
[vendor census](../RE-002-node115-vendor-census/). The [results](comparison.log)
cover one call to the scan, eleven to MaxBytesForLevel, four to
NumLevelBytes, and five calls and a tail jump to TotalFileSize.
All 22,715 bytes across twelve functions had prior dependency credit.

## Why the previous lookup failed

Both accessors sign-extend ESI. Index -1 places the limit eight bytes
before the supplied array and the group 24 bytes before it. The prior
model returned the last list element. It also missed the narrowing at
the limit accessor for indices with nonzero high words. This blocked
the signed displacement comparison. [PR #8881](https://github.com/lalalune/hyperliquid-source/pull/8881)
corrects both accesses. The old implementation disagreed in 108 of
621 cases per accessor. The integrated implementation passes all 1,242,
plus 1,364 scans tested against the highest blocking level. IndexError
means the address falls outside supplied storage. The node's unchecked
read has no exception behavior established here.

The original packet checker also compared its absolute objdump input
path to a different checkout's path. The only normalization replaces
that specific header prefix. All five original exports, their hashes,
the remaining text and every instruction stay intact. The [offline log](offline.log)
retains the prior verifier and model hashes, the intermediate manifest
failure, the header failure, and the release and debug results.
The reviewed model and test pins landed on main before this packet.
Replaying at f45977e67 gave identical results.

## Reproduction

Run from the repository root with GCC, Python and Capstone as recorded
in the log. Only the public headers are compiled. No node runs.

```bash
set -e
p=research/work-items/RE-001-node115-rocksdb-level-access
d=work/rocksdb-level-check
bash "$p/layout.sh" ~/.cargo/registry/cache/*/librocksdb-sys-0.11.0+8.1.1.crate "$d"
git show 26d9986994d6cee8dc25f29b8c64a3141707d604:tools/downward_group_scan_115.py > "$d/before.py"
python3 -B "$p/verify.py" --prior "$d/before.py" > "$d/comparison.log"
cmp "$d/comparison.log" "$p/comparison.log"
# The original checker and its census open this path. Keep existing inputs intact.
test -e work/hl-node-115.bin || ln -s ../artifacts/node/115/hl-node work/hl-node-115.bin
python3 -B research/work-items/RE-001-downward-group-scan-115/verify.py
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

The full refit operation, concurrent state changes, failure cleanup and
indirect transfers are outside this comparison. No milestone changes.
