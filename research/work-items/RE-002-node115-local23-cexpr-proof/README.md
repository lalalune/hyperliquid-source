# RE-002 #3929 · cexpr and the RocksDB write boundary

Storage / vendored-crates, Linux x86-64 node #115 only. ELF virtual addresses
before load bias. SHA-256 of `artifacts/node/115/hl-node` is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned revision `ba5a3c6178520cae7e6bfb38ef0ab7b28779f0e8`.
Shared HEAD advanced to `6670d3d45ec602add82c776f12ab49f3c804f210` during
analysis. The vendor tree, storage-relocations-wave4 packet and selected
byte-windows row agree across those revisions.

Does the export macro on the write declaration identify cexpr in #115?
What happens when the C wrapper encounters successive forwarding receivers?
The [prior DBImpl trace](../RE-012-node115-i11358-pair-b/README.md) covers
the first mismatch. The [StackableDB table](../RE-002-node115-rocksdb-stackable-db-vtable/slots.tsv)
already names slot 28. The additional finding here is the bounded sequence
of four receiver substitutions, its alternating call sites and the common
status path for all five outcomes.

## Build evidence

Paths below start in `src/node115-db/vendor/`. The licensed
`cexpr-0.6.0/Cargo.toml` and `src/expr.rs` supply bindgen 0.65.1's
expression parser. In `bindgen-0.65.1/ir/var.rs`, parse_macro uses
IdentifierParser with previously parsed macros and maps failure to None.
The macro cursor handler then continues. In
`librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/c.h` the non-Windows
ROCKSDB_LIBRARY_API on rocksdb_write has an empty replacement list.
The native probe passes that identifier alone to cexpr's public
macro_definition with an empty environment. It fails because the parser
requires an expression after the name. Appending literal 1 yields Int(1).
This models tokens without running clang. No other identifier is referenced.

The sys crate's build.rs copies bindings-x86_64-unknown-linux-gnu.rs and
returns for that target with ROCKSDB_INCLUDE_DIR unset. Its alternate path
invokes bindgen. The checked declaration takes db, const options, batch and
char** errptr. The empty export macro contributes no argument or value.
The build dependency can compile even when generation is skipped. This
evidence cannot identify the original host generator or place cexpr in #115.

## ELF observations and interpretation

The [placed Rust comparison](../RE-009-i3910-storage-relocations-wave4/comparison.json)
record 82 identifies rocksdb_write at displacement offset 68. Rechecking
both body hashes and comparing without masks gives 362/370 equal bytes.
Offsets 287–290 and 294–297 remain different, exactly the two outstanding
relocation fields. The call at 0x2a0e6c2 (ff 15 b0 88 ad 03) resolves
through 0x64e6f78 to 0x5d34410. RCX points to a cleared eight-byte stack
slot reloaded after return, consistent with rocksdb-0.21.0/src/{db,ffi_util}.rs.

The shim reads the DB pointer at [RDI]. Its first comparator loads a
RELATIVE relocation at 0x64ed088 to 0x5d2d3e0. A separate relocation at
0x64c83a0, 0xe0 past the StackableDB address point, selects the same body.
RTTI names StackableDB and base DB. That body loads RSI from [RSI+8]
and calls [vptr+0xe0] at 0x5d2d403. This matches the forwarding Write
in rocksdb/include/rocksdb/utilities/stackable_db.h and the wrapper in
rocksdb/db/c.cc.

Each equality advances RSI through +8. Later comparisons reuse the previous
equal function pointer. A mismatch after zero or two advances calls RAX,
after one or three calls R8. Four equalities lead to an unconditional
indirect call through the next vptr at 0x5d3449e. This bounds the inlined
checks only. The next callee can itself forward.

Under SysV AMD64 and the Itanium C++ ABI, all paths pass stack Status
return storage in RDI, current receiver in RSI, options in RDX and batch
in RCX. At 0x5d344a4 a zero first status byte skips the helper. Otherwise
0x5d2e0e0 receives the saved errptr and Status address, consistent with
SaveError. No live receiver, helper internals or runtime outcome is assumed.
Changing only 75 55 to 74 55 at 0x5d34489 in a scratch copy rejects the
fourth guard after digest verification. No bytes are normalized.

## Offline replay

Python 3.12.14, Capstone 5.0.7 x86-64 Intel syntax, pyelftools 0.33,
installed rustc +1.95.0 (59807616e), native macOS arm64 probe. The script
compiles vendored libraries sequentially with rustc in a temporary work/
directory. Only the independent macro probe executes. The verifier checks
three selected PC-relative signed four-byte FDE location/range pairs.
Run from the repository root with work/ present.

```sh
p=research/work-items/RE-002-node115-local23-cexpr-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two runs in a temporary checkout layout gave identical stdout. No new
byte coverage or build gate credit. Establishing original cexpr use would
require independent target-build evidence such as a recovered host build
record specifying the generator, enabled features and header inputs.
