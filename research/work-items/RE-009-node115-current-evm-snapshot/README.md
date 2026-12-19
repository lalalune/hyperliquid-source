# RE-009 · Saving the current EVM checkpoint and its three hash records

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.

This extends the [checkpoint selector](../RE-011-evm-db-checkpoint-hashes-115/README.md),
[property collection](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
and [cache reader and writer](../RE-009-node115-checkpoint-hash-cache/README.md).
The [native implementation](../../../src/node115-db/rocksdb-checkpoint/lib.rs)
now exposes the explicit directory branch as `checkpoint_evm_at`.
The [Rust experiment](probe.rs) reconstructs the outer save, projection
and sidecar dispatch. The [offline fixture](main.rs) runs on a native hub.
[Exact-height restore](../RE-009-node115-exact-evm-restore/README.md)
uses the same implementation. Splitting off the fixture changed local
symbol names and a source coordinate. Both target directories reproduced
the original object bytes. The new checks follow the original logs.

## Directory and return value

The .text search for FF 15 / FF 25 displacements to slot 0x64e61d0
finds eight calls. At 0x3915d55, ECX is cleared before the call and
0x3915d6d scans for the requested height afterwards. At 0x269ab9a and
0x4e363ea the closures load the two adjacent words for RCX and R8.
Those loads alone do not establish which option was supplied.

* With RCX zero, 0x38c3133 calls 0x1692ff0 with the height from RDX.
  After testing the typed regular-file marker at 0x1693036, the branch
  at 0x1693056 can bypass both properties and native creation. The path
  still reaches the sidecar write.
* With a supplied slice, 0x38c3111 goes directly to 0x1692ca0 with
  selector 2 and the original pointer and length. This skips the early
  marker check. The shard publisher prepares the directory, creates the
  EvmState checkpoint at 0x1692e02 and attempts marker publication at
  0x1692e90. A returned error is discarded. The caller takes an owned
  copy of the supplied path. It does not append the height.
* Both branches pass the chosen string to 0x38c2580 at 0x38c3192
  and return it. The writer drops a returned error at 0x38c264b.
  The [restore reader](../RE-009-node115-owned-evm-restore/README.md)
  also calls that writer at 0x38c292d.

A completed height can therefore retain an older database while the
current records overwrite its JSON. The two-version experiment below
demonstrates this order on synthetic inputs. It does not establish that
live callers supply inconsistent records.

## Fields and checksums

The loader places three 0x908-byte values together and stores the hub
at +0x1b18. Each starts with the 248-byte [route](../RE-009-node115-db-router-construction/README.md).
Only absent pending maps and absent hourly writers are exercised.
The Rust field names and the consolidated type are inferred.

| Route | Record offset | Record extent | Bytes passed to update |
| --- | --- | --- | --- |
| 26 · Ea | 0xf8 | 0x810 | 0x800 |
| 27 · Ec | 0xa00 | 0x810 | 0x800 |
| 28 · Es | 0x1308 | 0x810 | 0x800 |

At 0x38c2e5e the shared import is memcpy. Each record gets its own
unkeyed BLAKE3 state. The platform detection, update and finalize
slots are 0x64df488, 0x64df510 and 0x64df518. The three results reuse
the same scratch space. There is no digest comparison on this path.
The sidecar wrapper starts from the original object and gathers all
three complete records again, including the counters. The template at
0x44f3c9 supplies the suffix `/lt_hashes.json`. The pointer at 0x646e800
identifies l1/src/evm/hash.rs line 68 column 27.

## Machine comparison

| Entry | Target | Equal raw | Compared after relocations | Role |
| --- | ---: | ---: | ---: | --- |
| 0x38c2e00 | 1,073 | 974 | 1,073 | Current save |
| 0x38c2580 | 271 | 236 | 271 | Sidecar dispatch |
| 0x160b3a0 | 2,350 | 2,143 | 2,350 | Published BLAKE3 update |
| 0x422f030 | 740 | — | excluded | Lower writer, 267-byte offline projection (280 before 2026-12-19) |

[Records](records.json) and [rebuilt bytes](rebuilt.hex) retain the
full comparisons. The [verifier](verify_save.py) binds function sections
to live symbols and decodes the target FDEs. The 86 four-byte fields
are PC32, PLT32 and GOTPCREL. Addends other than −4 select the second
IV half, the second dispatch table and the build-mode state word.
Both five-entry switches are checked against their object relocations
and decoded instruction boundaries. The IV, diagnostics, static layouts,
imports and slot targets are checked separately. Rebuilt caller and
vendor paths differ. The BLAKE3 source coordinates agree. No original
Cargo graph, helper interior, exception table, vtable or whole-ELF
identity follows from these matches.

[Earlier builds](exploratory.json) include a 2,773-byte BLAKE3 1.8.5
update, a 1,591-byte save, a 264-byte dispatch without the caller
argument and a 1,073-byte save with 17 differences outside relocations.
Passing the save function through a function pointer preserves a general
entry for comparison. The matching update used BLAKE3 1.7.0. The
comparison does not uniquely identify the upstream release.

The offline entry rejects an existing replacement tree overlapping an
open database before recursive removal. This is a fixture precaution.
Callers must still supply private disjoint trees. The shard and writer
adapters do not reconstruct all native errors, logging or filesystem
races. The directory split originally changed inlining in the property
probe. Taking a generic path reference keeps the native creation helper
available separately and restores the earlier 608-byte comparison.

## Evidence

Change types: non-ui

Test results: Locked offline Rust 1.95.0 release with overflow checks,
ThinLTO, jemalloc and Capstone 5.0.7. Run from the repository root with
the cached crates and native archives.

```sh
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-current-evm-snapshot
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Synthetic rows exercise all three prefixes. The
checksum checks compare with the independent ABCI accumulator, change
both counters and flip the final payload byte. Reopening the checkpoints
read-only distinguishes the first and second versions. Controls cover
marker contents, malformed JSON, independent marker and sidecar failures,
a live directory and the deliberately rejected Rpc tag. The latter
accounts for the caught panic. All 3,694 one-byte mutations including
344 operand changes were rejected.

Runtime logs: [Synthetic offline probes and static comparisons](validation.txt).
The captured node was never run.
