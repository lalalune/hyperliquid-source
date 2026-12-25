# RE-002 #3929 · Lazycell and the RocksDB environment destructor

Storage / vendored-crates, non-UI. Linux x86-64 node #115 only.
SHA-256 of `artifacts/node/115/hl-node` is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial revision `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582`.
The shared checkout advanced to `96123f3d0b4046c625a70361732835c35dad9207`.
Git showed no differences in the vendor tree, native comparison shard or
source-link packet between those revisions.

## Which object does the environment release destroy?

The [retained options study](../RE-009-node115-owned-db-open-budget/retained-options/README.md)
described the order of the releases. Its [cache follow-up](../RE-009-node115-owned-db-open-budget/cache-control/README.md)
followed the +24 field. The [FFI inventory](../RE-009-node115-storage-mapped-inventory/rocksdb_ffi_surface.tsv)
lists a single direct caller of rocksdb_env_destroy. Here the +16 field
is traced through that caller to two distinct deallocation decisions.
All addresses are unrebased ELF VAs.

* Nine 161-byte ranges and one 192-byte range have paired null and
  locked decrement checks. For the longer range at 0x3d5a400 the
  zero result for the +16 field passes its address to the call at
  0x3d5a439. RELATIVE slot 0x64e2128 selects 0x5c41470. This helper
  dereferences the field, saves the allocation in rbx and passes the
  pointer at allocation+16 through slot 0x64ec450 to 0x5d34dc0.
* The C wrapper tests byte +8 before loading the pointer at +0.
  Nonzero skips the virtual call, as does a null pointer on the zero
  path. Otherwise 0x5d34dd9 calls through the pointee's vptr+8.
  On normal completion all three paths reach 0x5d34ddc and tail-jump
  with the original wrapper and size 16 through PLT 0x63f0d80.
  JUMP_SLOT 0x64ee310 names sized delete `_ZdlPvm`. The vendored
  `rocksdb/db/c.cc` identifies the flag as is_default and the guarded
  operation as deletion of rep. The concrete virtual target remains open.
* Back in 0x5c41470 the comparison with -1 follows the native call.
  Unless equal, the helper atomically decrements the word at allocation+8.
  Only a zero result tail-dispatches via 0x64df4a0 to 0x635de30 with
  (allocation, 24, 0). The Arc strong and weak roles and allocation
  release are inferred from the gates and rocksdb-0.21.0/src/env.rs.
  The comparison does not protect the earlier payload load.
* The adjacent +24 path uses 0x64e2120 instead. Its helper has the
  same allocation offsets and size but calls the cache destructor.
  In each outer FDE the first two LSDA entries cover the six-byte calls.
  At 0x3d5a400 the environment pad 0x3d5a48e repeats the cache gate,
  while the cache pad 0x3d5a489 jumps past it. The shorter ranges
  subtract 31 from both relative pad offsets. This establishes cleanup
  placement without assuming an exception crosses the C ABI.

## Build attribution

Under `src/node115-db/vendor`, lazycell-1.3.0/Cargo.toml identifies the
licensed candidate. Its src/lib.rs borrow_with returns a cached value or
computes and fills it, panicking on reentrant fill. bindgen-0.65.1/ir/item.rs
uses this for canonical_name. Function generation in codegen/mod.rs reads
the name before duplicate checking. librocksdb-sys-0.11.0+8.1.1 declares
bindgen as a build dependency. For GNU Linux x86-64 with ROCKSDB_INCLUDE_DIR
unset, build.rs copies existing bindings and returns before generation.
The copied extern C declaration agrees with rocksdb/include/rocksdb/c.h
and the EnvWrapper drop call on a single mutable handle pointer.

These facts describe the independent source. The three literal searches
in offline.log cannot establish absence of optimized code. No target
lazycell version, build invocation, populated Env field or dynamic
destructor execution is proven. No new build, coverage or gate credit.

## Offline replay

Run at repository root with Python 3 and pyelftools (tested on macOS
arm64 with Python 3.12.14 and pyelftools 0.33). Initial inspection used
GNU objdump 2.47.20260726 with -d -Mintel and bounded start/stop VAs.

```sh
p=research/work-items/RE-002-node115-local23-lazycell-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier parses selected PC-relative FDEs and LSDA rows directly,
checks instruction fields and RELA destinations, and compares the two
native ranges with the [linked reference](../RE-002-node115-rocksdb-snappy-source-link/linked-code.bin)
using dep-native-libraries-01.json. Both source and target hashes pass,
91/91 bytes equal without masks. The log gives the raw helper chains
(entry slot, helper, C slot, C entry, tail slot, tail entry), caller
and LSDA prefixes. All ten selected pairs pass. Redirecting the longer
call to the valid cache slot and separately changing its LSDA destination
to the cache pad both fail in memory after digest validation. No target
execution. Which constructor, if any, populates the +16 field in #115?
