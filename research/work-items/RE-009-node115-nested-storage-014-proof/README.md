# RE-009 #3910 · Default family at the #115 checkpoint property boundary

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout `eaaf1086bdb50388144b27258334bf68aa187587`.

## Question and prior scope

Which family does the unqualified lookup use when the native receiver has
the DBImpl primary vptr? The [earlier property packet](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
identifies the three names, fold and C API. The [ticker study](../RE-001-stats-ticker-map-115/README.md)
identifies the table. Individual vendor windows already exist in byte coverage.
This adds the conditional call edges and missing-metadata return across them.
No new window memberships or gate credit.

`src/node115-db/rocksdb-checkpoint/Cargo.toml` builds an offline library using
the parent node115-db shard types and rocksdb 0.21.0. Its lib.rs properties
adapter calls DB::property_value per name and shard. The vendored
rocksdb-0.21.0/src/db.rs selects rocksdb_property_value. Neither the offline
adapter nor any synthetic probe is claimed as a production entry point.

## Observations

* The fold at 0x169b68a calls 0x16971b0. On the C-string success path,
  0x16971ef calls through 0x64e20e8 to 0x5d34640. The wrapper dereferences
  the handle, builds a pointer and strlen pair for a non-null name and calls
  slot +0x1c8 at 0x5d346a7 with receiver, pair address and output address.
* The zero-offset table at address point 0x64c9368 has DBImpl RTTI with
  DB base. RELA at 0x64c9530 resolves that slot to 0x5d2fb80. It saves
  +0x1c0 in r13 before calling +0x3e8 at 0x5d2fba1. The latter resolves
  to 0x5d48510, which returns the pointer at receiver+0x740.
* The saved 0x5d63c00 differs from 0x5d32870 at 0x64ed150. MOV preserves
  flags, so JNE at 0x5d2fbb1 takes 0x5d2fc28, skipping the nested receiver
  loads. The tail jump at 0x5d2fc3e passes the original receiver in RDI,
  the returned pointer in RSI, the pair address in RDX and output in RCX.
* 0x5d63c2f passes the pair to 0x5eee790. The caller clears the output
  and calls slot +0x30 on the returned family before testing the saved
  lookup result. A null result takes 0x5d63cf8 and returns false via
  0x5d63ccf. On normal returns with intact canaries, the C wrapper skips
  strdup, disposes the temporary and returns zero. Rust tests r14 at
  0x169720f and stores zero and 0x8000000000000000 at result offsets 0 and 8.

## Interpretation and limits

The overloads in vendored librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/db.h,
db/db_impl/db_impl.cc and db/c.cc support the names DefaultColumnFamily,
GetProperty, GetPropertyInfo and the interpretation of the Rust result as
Ok(None). This explains why the adapter needs no family argument on this
path. It does not show any of the three known names actually miss.
The next binding is to follow an opened shard's handle to its installed
vptr. Other dynamic receivers, exceptions and actual metric values remain
open. No target execution, source build or equivalence claim.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7 x86-64 Intel detail,
  pyelftools 0.32, GNU binutils 2.42 for exploration. make doctor and make
  verify passed on the base. Doctor reports exact_rebuild_ready false.
  Replay below from repository root passed.
- Proof of change: verify.py decodes seven actual .eh_frame records at TSV
  leads and checks selected instruction paths, nine relative relocations
  and three PLT imports. No normalization. Full FDE hashes identify inputs,
  only listed paths are semantically checked.
- Runtime logs: [offline.log](offline.log) includes raw instruction bytes and
  two rejected in-memory mutations after authentication. Replacing the
  method addend with the comparison target forces equality. Reversing JNE
  to JE invalidates the taken edge independently.

```sh
p=research/work-items/RE-009-node115-nested-storage-014-proof
python3 "$p/verify.py" >work/n014-replay.log
cmp "$p/offline.log" work/n014-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
