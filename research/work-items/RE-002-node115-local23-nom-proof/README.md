# RE-002 #3929 · nom and the RocksDB version logger

Storage, vendored-crates. Linux x86-64 node #115 only.
SHA-256 of `artifacts/node/115/hl-node` is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned revision `96123f3d0b4046c625a70361732835c35dad9207`.
Shared HEAD observed at `04440a314c2fd3c12b49c4731ebc07161f27158d`.
The vendor tree had no diff from the assigned revision.

Which code selects the patch number for the DB startup log, and what
does that establish about the local parser dependency? Previous tag
evidence identifies a string. This check follows the separate numeric
construction and its consumer without relying on the tag.

## Static observations

Addresses are ELF virtual addresses before load bias. The three ranges
in offline.log come from .eh_frame signed PC-relative FDEs sharing
zPLR CIE 0x13d7108. The log records whole-range hashes and selected
instruction bytes, with no masks. It resolves three PLT jumps through
.rela.plt JUMP_SLOT records and the linked dynamic symbols.

* At 0x5d8727e the caller loads RDI from [RBX+0x360] and calls
  0x5d66f90. After an intervening call it loads the same field into
  RSI for two calls, then into R12 before referencing the compression
  support heading at 0x9686f0.
* The callee preserves the incoming pointer in R12, sets ESI to one
  and passes RSP+0x10 in RDI to 0x620a710. It loads RCX from that
  result slot, puts R12 in RSI, clears EAX and supplies the format at
  0x439304 and level 5 to 0x5fceda0. The subsequent comparison skips
  sized delete when the pointer equals RSP+0x20. Otherwise the size
  is the word at RSP+0x20 plus one.
* The formatter saves RDI in RBX and ESI at [RSP]. Single-character
  string constructions precede stores of ASCII 1 and 8 into buffers
  referenced at +0x70 and +0x30 respectively. The first dot append
  uses the latter object. The minor append loads its source and length
  from +0x70/+0x78. The low byte test at 0x620a8f5 jumps to 0x620aa90
  on zero, bypassing the patch construction. Fallthrough writes ASCII
  1 at 0x620a925 and reuses the +0x70/+0x78 pair after another dot
  append. Both paths have length stores at [RBX+8].

## Interpretation and source check

Assuming SysV AMD64 and the libstdc++ C++11 string ABI, this fits
DBImpl construction passing info_log to DumpRocksDBBuildVersion,
then the file summary, two options dumps and DumpSupportInfo. The
version call has a hidden result pointer and with_patch=true. The
expected formatted argument is 8.1.1. The cleanup fits a 16-byte
offset to inline string storage. These names and field meanings are
inferences from the call sequence in rocksdb/db/db_impl/db_impl.cc,
the default argument in rocksdb/include/rocksdb/version.h and the
local build_version.cc selected by build.rs, all under
`src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1`.

Under `src/node115-db/vendor`, MIT nom-7.1.3 supplies complete and
many1 to cexpr-0.6.0/src/literal.rs. At digit exhaustion complete
turns Incomplete into a recoverable error, allowing many1 to return
the digits already read. digits.rs demonstrates both outcomes with
a streaming decimal parser and separately passes the actual three
header definitions as identifier/literal tokens to cexpr. The verifier
uses the resulting integers to check the three immediate stores.

This is a local parser experiment. The sys crate uses bindgen 0.65.1
with cexpr as a build dependency chain. For x86_64-unknown-linux-gnu
with ROCKSDB_INCLUDE_DIR unset it copies pregenerated bindings. The
alternate generator reads rocksdb/c.h. The probe supplies version.h
tokens explicitly and makes no claim that bindgen encountered them.
The C++ compilation consumes the header directly. Target nom linkage,
original generator and build flags remain unknown. Identifying nom
would require independent build records or a target parser caller.
No target execution, exhaustive branch validation, source byte match,
new coverage or acceptance gate is claimed.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64, GNU objdump
2.47.20260726 with -d -Mintel for inspection. The script uses installed
rustc +1.95.0 (59807616e) sequentially in a temporary work/ directory.
Only the native probe runs, tested on macOS arm64. From the repository root:

```sh
p=research/work-items/RE-002-node115-local23-nom-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two runs produced identical stdout. After digest verification, changing
the caller's flag to zero and changing the patch digit to 2 separately
in memory failed at the corresponding instruction checks.
