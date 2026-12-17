# RE-002 #3929 · RocksDB direct-read dispatch in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. The source executable uses
`node115-db` and its Cargo.lock has no RocksDB package. Which factory values
reach the read allocation through the two receiver choices?

## Observations

* In the factory at 0x60030e0, byte +2 of the options selects ECX=4096
  when clear or the return of 0x6021990 when set. Both edges meet at
  0x60034a1. The call at 0x60034ae supplies the same options in R8.
  All four normal constructor CFG paths install the PosixRandomAccessFile
  address point 0x64d0eb8 and save options[2] and RCX at +0x2c and +0x30.
* At 0x5d46bf1 a separate construction sequence installs the tracing
  address point 0x64d0af8 at +0x10 and copies one file pointer into
  +0x20 and +0x28. At 0x6043e0a and again at 0x6043e2e the reader
  selects its embedded +0x10 receiver if the first pointer is nonnull
  and its byte +0x68 is set. Otherwise it loads the pointer at +0x20.
  Each tracing thunk loads receiver[+0x10], thus reader[+0x20], then
  tail-jumps through the original slot. The second selection only runs
  if the first call returned nonzero AL. The zero edge goes to 0x60446f0.

| Slot | Tracing thunk | POSIX getter | Result |
|---|---|---|---|
| +0x38 | 0x5d44d80 | 0x6017060 | zero-extended byte +0x2c |
| +0x40 | 0x5d44d90 | 0x6017070 | qword +0x30 |

* From 0x6043e4a the reader masks the offset with negative alignment,
  rounds the exclusive end up by unsigned remainder, subtracts the
  masked start, rounds the span up again and adds one alignment unit
  for the call at 0x6043eb6. Its PLT jump uses JUMP_SLOT 0x64ee368
  for `_Znam`. The second rounding matters for synthetic alignment 6,
  offset 10, length 1, where the mask gives 10, span 2 and request 12.

## Interpretation and limits

Method and caller names follow existing librocksdb-sys 0.11.0+8.1.1
[source comparisons](../RE-002-node115-rocksdb-snappy-source-link/) and
[text comparisons](../RE-002-node115-rocksdb-snappy-text-tail/).
The earlier [tracing](../RE-002-node115-rocksdb-fs-trace-random-vtable/)
and [POSIX](../RE-002-node115-rocksdb-fs-posix-random-vtable/) tables
give individual slots. The join here explains why both receiver choices
preserve use_direct_io and GetRequiredBufferAlignment for this backing type.
The 4096 fallback is stored on the buffered path. Direct reads use the
LogicalBlockSizeCache result assuming stable options.

The join is conditional on this file type and layout. No proof that a
specific factory invocation feeds a particular reader, or that every
reader uses POSIX. The verifier checks selected instruction runs and
local branches within nine decoded FDEs, with normal constructor paths
only. It excludes exceptional exits and the remainder of Read.
The MIT Rust model uses wrapping arithmetic and reports zero divisor
explicitly where the target has DIV. Synthetic inputs test arithmetic
only. No target execution, linked Rust byte match, masks, new body credit,
dependency integration or gate change.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
  rustc +1.95.0. Run from repository root with work/ available.
- Proof of change: four RELATIVE method entries, two RTTI chains,
  two dispatch sites and one imported allocator. The negative control
  replaces the actual POSIX +0x38 RELA addend in memory with the valid
  +0x40 destination after authentication. Replay rejects the substitution.
- Runtime logs: [offline.log](offline.log) records raw static checks and
  Rust test status. Only the independent Rust test executable runs.

```sh
p=research/work-items/RE-002-node115-join-linkage-proof
python3 "$p/verify.py" > work/jl-replay
cmp "$p/offline.log" work/jl-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
