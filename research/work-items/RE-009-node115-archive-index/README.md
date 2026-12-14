# RE-009 · Archive reader ownership and hash lookups

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## From the three routes to the reader stack

The [router callers](../RE-009-node115-db-router-callers/README.md)
establish the group at 0x5b57a00. After 0x51d04f9, the owner saves
the leading word and splits the rest into 176 and 736 bytes. The
copies at 0x51d0820 and 0x51d0838 reassemble both pieces after the
word. At 0x51d09c7 the first 920 bytes go to the address supplied
in RDI. Two callers pass RBX+0xb30 through slot 0x64e7428 and check
the low dword against 2. On the lower branch they pass the same address
to 0x232e7d0 at 0x2aec04a and 0x2cb766a, then move the resulting
120 bytes to RBX+0x16a0. The alternate branch stores INT64_MIN there.
The higher-level configuration decision remains outside the probe.

| Selector | Prefix | Input table | Reader | Hash or height operation |
| --- | --- | ---: | ---: | --- |
| 21 EvmTxs | Et | +32 | +0 | 0x2698760 |
| 22 EvmBlockNumbers | En | +280 | +40 | 0x2698b20 |
| 23 EvmBlocks | Eb | +528 | +80 | [Height read](../RE-009-node115-native-block-reads/README.md) |

Each clone reads the vector length and bytes, increments the shared
handle and copies the kind byte. The writer and pending tree stay with
the owner. Landing pads at 0x232e9c1 and 0x232e9d0 release initialized
readers via 0x22fc9b0. That routine frees the vector if allocated,
decrements the reference count and tail-calls through 0x64e20f0 on
the last owner. The [projection](projection.rs) uses the existing
route layout with absent writer and pending tree. Their payloads and
the extra receipt writer are never accessed in the projection.

## Stored keys and results

The [index implementation](../../../src/node115-db/archive-block/index.rs)
is enabled with `archive-index`, which includes the native reader. This
keeps the earlier native-only ThinLTO comparisons reproducible. Building
the new accessors unconditionally with the native feature had changed
the point body from 257 to 649 bytes and wire conversion from 467 to 909.
The existing archive build remains independently checkable.

* The transaction calls carry evm_rpc/src/evm_store.rs locations 278:66
  and 369:66. The six number calls carry 452:61 and advance the receiver
  by 40 bytes. [Records](records.json) include the direct-reference scan,
  decoded instruction sites and SHA-256 of each complete caller FDE.
* Both accessors concatenate the dynamic prefix and two consecutive
  16-byte loads from the supplied digest, then append an empty byte
  vector. Both call [get_pinned](../RE-009-node115-pinned-block-value/README.md).
  Missing values, read errors and invalid records converge on absence.
  The decode error paths format and discard the [same diagnostic](../RE-009-node115-stored-archive-errors/README.md).
* Both set depth 32. The number branch uses 0x64e2580 → 0x348e980,
  checks tag 9 and takes the word at +8. The transaction branch calls
  0x1a17fb0 and takes 16 bytes at +8 on tag 9. Its map and sequence
  paths use the same unsigned decoder at 0x1a188e9, 0x1a1893a,
  0x1a18fec and 0x1a19296. Missing and duplicate templates refer to
  `blockNumber` and `index`. The adjacent sequence text names
  `EvmTxLookup` with two elements. Neither caller checks for a remaining
  suffix after the first decoded value. Rust field names and the use
  of u64 for both unsigned results are reconstruction choices.
* [The combined test](../../../src/node115-db/archive-block/tests/archive_index.rs)
  uses a fresh offline database, both extreme digest patterns and
  independent reader lifetimes. It obtains the block reader before
  dropping the index and then reads a checked block at the resolved height.
  The materialized block-reader handle is a convenience of the Rust API.
  No RPC execution or validation of block contents against the lookup key
  is inferred from these reads.

## Comparison

| FDE start | Role | Source / target | Raw equal | Result |
| --- | --- | ---: | ---: | --- |
| 0x232e7d0 | Three table clones | 537 / 537 | 485 | First-party |
| 0x22fc9b0 | Table drop glue | 50 / 50 | 42 | Rust core |
| 0x2698760 | Transaction lookup | 6,297 / 950 | — | Excluded |
| 0x2698b20 | Number lookup | 1,113 / 1,041 | — | Excluded |

The [initial probe](exploratory.json) matched the constructor extent
but differed in the final stores beginning at offset 363. The final
probe preserves the function pointer and uses one code generation unit
for the probe crate. Its transaction reader inlines the visitor that
the target calls separately. No credit for the 5,436-byte visitor,
either accessor, whole callers, linked data, helper interiors or ELF.
[Raw rebuilds](rebuilt.hex) include both non-matches. The two matches
mask only four-byte PLT32 and GOTPCREL fields with addend -4. The
verifier checks resolved slots, imports and both local cleanup edges.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, ThinLTO, overflow checks, jemalloc and Capstone
5.0.7. Run from the repository root with locked dependencies cached.

```sh
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-archive-index
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both build directories passed 19 tests per profile.
The [probe](probe.rs) exercises reverse digest order, wrong shard,
length, missing, malformed and duplicate fields, unknown fields,
signed and maximal unsigned values, an unread suffix and reopen.
All 587 single-byte mutations including 60 operand bytes were rejected.

Runtime logs: [Offline test and comparison output](validation.txt).
The captured ELF was analyzed statically. Only fresh synthetic databases
were opened.
