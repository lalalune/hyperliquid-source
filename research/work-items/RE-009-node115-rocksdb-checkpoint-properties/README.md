# RE-009 • RocksDB properties and EVM checkpoint creation

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The native reconstruction lives in [node115-rocksdb-checkpoint](../../../src/node115-db/rocksdb-checkpoint/lib.rs).
Its manifest depends on the repository's database crate and the published
Rust rocksdb 0.21.0 binding. The offline driver in probe.rs additionally
uses tikv-jemallocator 0.6.0. The existing byte-map fixtures remain separate.

## From an incomplete checkpoint to the property results

The [DbHub caller comparison](../RE-009-node115-db-cgu-logic-byte-matches/README.md)
previously used placeholders for collecting and consuming statistics. The
typed EVM marker skip at 0x1693056 jumps over all this work to 0x1693168.
On the other branch the three borrowed strings appear in the following order.

| Pointer | Length | Property |
| --- | --- | --- |
| 0x47b310 | 31 | rocksdb.cur-size-all-mem-tables |
| 0x47b32f | 25 | rocksdb.block-cache-usage |
| 0x47b348 | 27 | rocksdb.size-all-mem-tables |

0x1693117 calls 0x16941e0. The outer vector allocation at 0x169b4a0
uses 32 bytes per shard. Its fold at 0x16991e0 calls 0x1694390 for each
shard. The inner allocation at 0x169b590 uses 40 bytes per property. At
0x169b68a the lookup calls 0x16971b0. This full function matches the
published crate's property_value_impl with common C string conversion,
rocksdb_property_value at 0x5d34640, strlen, UTF-8 conversion and free.

A null C pointer leads to a successful absent result at 0x16972ef. The
caller copies the option representation unmodified on success. On an
error, the caller releases the error allocation when present and sets
the leading word to INT64_MIN at 0x169b69b or 0x169b6b7. The common store
at 0x169b641 keeps the property key. No successful string is parsed as
an integer here. The probe parses the three known metrics only as a sanity
check on the synthetic native DB.

The Rust reconstruction collects a BTreeMap of shard to BTreeMap of
borrowed name to optional string. Its exact-size array corresponds to the
single captured pointer at iterator +0x48. A variable-length slice instead
produced a 665-byte outer fold against 649. The fixed array and
unwrap_or_default reproduce both 0x16991e0 and 0x169b590.

The call at 0x1693124 reaches the 1,317-byte BTreeMap destructor at
0x16957a0. This identifies a cleanup boundary. There is no evidence that
the map is persisted or logged by this call. The offline observer exposes
the collected values to the test before dropping them.

## Copy and publication

0x169314e passes selector 2 to 0x1692ca0. The branch at 0x1698c42 in its
callee 0x1698c00 follows checkpoint object construction at 0x1698c15.
For an existing directory the helper attempts remove_dir at 0x1698c5e,
disposes of a returned error and still tries the checkpoint. The [removal study](../RE-009-node115-checkpoint-removal-retries/README.md)
binds the initial attempt and delays of 1, 50 and 1,000 ms. The native
creation call at 0x1696f11 resolves through 0x64e20d0 to 0x5d342b0 with
EDX cleared. All three observed destruction sites use 0x64e2118.
After successful copying the caller at 0x1692e90 attempts an empty
typed marker. A returned error is disposed of via 0x1692ea1.

The offline API exposes a skipped retry and the marker's IO result.
It uses fresh, private synthetic trees. An incomplete destination can
have its EvmState subdirectory removed recursively before retry.
The probe never opens an existing user database. The native marker write
uses exclusive file creation. The node's generated temporary path, move
operation, crash durability and diagnostics remain outside
the comparison. The [owned open](../RE-009-node115-owned-native-open/README.md) uses
the default family alone. An earlier four-family fixture tested an
unsupported inference. Its [log](initial-validation.txt) is retained.
Full open-body identity, native option defaults, locking, chain state,
format version compatibility and complete database identity remain open.

## Measurements

The verifier decodes 31 complete FDEs and follows real Rust object-file
references from the compiled property, checkpoint and cleanup paths. The
twelve-codegen-unit build calls the 421-byte outer FromIterator
at operand offset 97 of the 110-byte property entry. This resolves the
previously inlined collector at 0x16941e0. The four-unit build keeps path
conversion inside creation. Each row identifies its build. Both use the
same Rust sources, locked dependencies and overflow checks. The [initial comparison](initial-creation.json) preserves
the 384-byte creation function with an outlined to_cpath against the
608-byte FDE at 0x1696e00. After introducing the separate removal retry
helper, the public Checkpoint::create_checkpoint rebuild includes the
path conversion. The entire 608 bytes agree outside 18 relocations.
The path conversion references from_utf8_lossy, the borrowed-byte CString
constructor, NulError formatting and the matching literal at 0x432965.
The C call through 0x64e20d0 passes zero as the flush threshold. The
returned error string path references strlen, from_utf8_lossy and free.

All 28 comparisons match after masking only compiler PC32, PLT32 and
GOTPCREL four-byte operands. Addends are -4 and +12. Raw agreement is
18,496 of 19,559 aligned bytes. The verifier checks GOT slots, imports,
non-inlined direct children, referenced literals and source locations.
It retains raw body bytes in rebuilt.hex, target bytes, hashes, bindings
and relocation records in records.json. Anonymous compiler hashes and
ThinLTO suffixes are removed only from displayed names after operand
resolution. They differ between build directories. No machine-code byte
or operand position changes for this display convention.

Six matches already have registry entries. The other 22 add 16,582 bytes
of dependency comparisons, including the 502-byte RocksDB property lookup.
There is no first-party credit or change to the identity milestone.

## Reproduction

Run from the repository root with Rust 1.95.0 and locked dependencies
cached. Native compilation needs C++, libclang and the ordinary dependencies
of librocksdb-sys. The driver creates a fresh directory under the build
directory. It needs a local filesystem with hard links and cp -al.

```sh
set -e
y=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
bash "$y/check.sh"
(cd "$y" && sha256sum -c MANIFEST.sha256)
```

The measured builds reused the repository's offline wave-2 RocksDB 8.1.1
and Snappy archives with ROCKSDB_LIB_DIR and SNAPPY_LIB_DIR pointing to
the archive directory and both STATIC variables set to 1. The archive
digests are in the log. The wrapper and storage code were built from
source with two code generation partitions. No claim of native archive equivalence
or independent C++ rebuild is made.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 ThinLTO with overflow checks,
Capstone 5.0.7, GNU binutils 2.47. Both builds passed the native fixture
and together reproduced the comparison records after label normalization.

Proof of change: The probe reads all three metrics on Exchange, Rpc and
EvmState, retains both unknown and invalid names as absent, then checkpoints
three prefixed keys in the default family. It changes the live values, checks that a retry skips reads,
and reopens the snapshot and both [restore](../RE-009-node115-restore-height/README.md)
destinations read-only. All nine reads retain their original values.
Controls cover stale directory removal, an unavailable shard, a directory
in place of a marker, an existing file in place of a DB, 46 rejected target
changes and corrupt entries on all aligned comparisons.

Runtime logs: [Offline validation](validation.txt). Only independent code
and native dependencies ran on synthetic data. The captured node was read
statically.

## Correction (2026-12-17, review finding 2)

The sentence "The native marker write uses exclusive file creation" above is wrong, and
the control "a directory in place of a marker" expected the wrong result. The original
text is kept. The call at 0x1692e90 goes through the relocated slot 0x64e09e0 to
0x1505a50, the marker writer of the
[restore publication packet](../RE-009-node115-restore-publication-staging/README.md).
Its verify.py now pins both 0x1692e90 and the error drop at 0x1692ea1 as facts in the FDE
0x1692ca0..0x1692fe9, and lists all eleven callers of that slot. 0x1505a50 returns at once
for a regular file. Otherwise it prepares the parent and writes an empty file with
`std::fs::write` below the configured base (open for write, create and truncate with mode
0o666; no exclusive flag). An external `mv` then publishes it. A directory at the marker
therefore receives the staged file and the call succeeds. The marker stays non-regular, so
no completed checkpoint is found at that height.

[lib.rs](../../../src/node115-db/rocksdb-checkpoint/lib.rs) replaced
`fs::File::create_new` with `checkpoint_evm_staged`, which calls `Staging::touch`. The
probe now expects the directory case to succeed with one empty file moved into the
directory and `find_checkpoint_at(39)` still `None`. Its output line reads "missing shard,
directory at the marker and checkpoint creation failure distinguished". The rerun is
appended to [validation.txt](validation.txt). Recorded symbol names drop the legacy
`17h<hash>E` hash and the anonymous-constant index, which follow the clone's absolute path
(`stable()` in verify_properties.py). records.json was regenerated once for that and
passes check mode from a second clone path. Bytes, relocations and all 28 comparison
results are unchanged.

## Check-mode rerun after 439de00070 (2026-12-17)

After 439de00070 (the removal retry formats its last error before the caller
discards it) check.sh exited 1 on main. The four-unit build now inlines both
rocksdb calls into creation, so nothing was found at the fixed operand offsets
29 and 172. The twelve-unit build no longer reproduced four bodies of the
property chain: 0x169b4a0 (411 rebuilt bytes against 233), 0x169b010 (356
against 1,094), 0x16973b0 (501 against 1,266) and 0x1699690 (432 against
1,138). Worktree reruns place the change at 439de00070: its parent 79921836b6
passes and 439de00070 fails the same way. A sweep over the codegen-unit count
at 7e74bd62a5 found the default sixteen reproducing every property, collection
and cleanup body, but its create_checkpoint outlines to_cpath (384 bytes
against 608, as in the initial comparison). Twelve units outline both calls of
creation with the CString conversion inside, and both bodies match. Counts 2,
3, 5, 6 and 9 differ on the property chain; 1, 7, 8, 10, 11, 13 and 14 lose the
property root or the creation symbol.

check.sh now builds creation with twelve units and the remaining paths with
the default sixteen. The verifier binds the two calls of creation by the
symbol of their PLT32 relocations rather than by operand offset. All 28
comparisons stay relocation-qualified, raw agreement stays 18,496 bytes, and
rebuilt.hex, the inventory and the 22 windows are unchanged. records.json
changes only in codegen_units and in one displayed label at 0x1696e00 offset
150 (`.Lanon` to `anon`, same destination 0x432965 and literal). The build
configuration remains an empirical choice; a later source change can move
these partitions again. See [validation.txt](validation.txt).

## Check-mode rerun after the rocksdb-checkpoint changes (2026-12-19)

On origin/main 4f7e504287 check.sh exited 1 with `checkpoint call Checkpoint3new`. The
twelve-unit build now inlines both rocksdb calls into creation: its 1,217-byte body calls
rocksdb_checkpoint_object_create and rocksdb_checkpoint_create directly and has no PLT32
relocation to Checkpoint::new. The sixteen-unit build of the same run calls Checkpoint::new and
create_checkpoint out of line (PLT32 at offsets 32 and 292 of a 426-byte creation), and both
bodies match 0x1697060 (331 bytes) and 0x1696e00 (608 bytes, to_cpath inside) after masking.
The rocksdb-checkpoint sources changed after 89ad137d34 (among them the kv module and the direct
call of create in checkpoint_evm_at); which change moved the partition was not bisected.

check.sh now builds once with sixteen units and passes that binary as the creation build. All
28 comparisons stay relocation-qualified, raw agreement stays 18,496 bytes, and rebuilt.hex,
the inventory and the 22 windows are unchanged. records.json changes only in codegen_units of
0x1697060 and 0x1696e00 (12 to 16). The caveat above still applies. See
[validation.txt](validation.txt).
