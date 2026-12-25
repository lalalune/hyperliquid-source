# RE-002 #3929 · clang-sys and the RocksDB write binding

Storage, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment baseline `ba5a3c6178520cae7e6bfb38ef0ab7b28779f0e8`.
Checkout observed after replay at `6670d3d45ec602add82c776f12ab49f3c804f210`.
Git diff between these revisions was empty for src/node115-db and the RE-009 census.

## Build-side evidence

Under `src/node115-db/vendor`, clang-sys-1.9.1/src/lib.rs declares a signed
argument count and unsigned index for clang_getNumArgTypes and clang_getArgType.
bindgen-0.65.1/clang.rs uses those interfaces when walking prototype arguments.
Its manifest allows clang-sys 1 and forwards runtime loading. In
librocksdb-sys-0.11.0+8.1.1, bindgen is a build dependency. build.rs copies
the checked-in GNU x86-64 declarations when ROCKSDB_INCLUDE_DIR is unset,
returning before generation. The fallback calls bindgen. This describes
available source paths only. No active Cargo resolution or libclang invocation
is assumed.

The copied extern C declaration agrees with rocksdb/include/rocksdb/c.h
on four pointers in order, including const options and a double pointer for
the error. In rocksdb-0.21.0/src/db.rs, write supplies default options and
write_opt passes three explicit arguments. ffi_util.rs appends the address
of a null error pointer. The fourth argument matters because the native
virtual call reuses its register for the batch.

## Observations and interpretation

All coordinates are ELF VAs before load bias. The prior
[caller census](../RE-009-i3910-rocksdb-crate-census/README.md) supplies
the rebuild at bodies.bin offset 865 and symbol for field +68. The replay
hashes both bodies and compares all 370 bytes at 0x2a0e680. Exactly 72
differ, covering the 18 four-byte relocation fields. No normalization.
The prior [table study](../RE-002-node115-rocksdb-stackable-db-vtable/README.md)
identifies slot 28. The new result connects those anchors through the
native wrapper and traces each guarded exit.

- 0x2a0e6c2 calls through 0x64e6f78. R_X86_64_RELATIVE places
  0x5d34410 there. RDI comes from [r12+0x30], RSI from the constructor
  result, RDX from saved batch and RCX points at [rsp+8], zeroed before
  the call and tested via r12 after it.
- At 0x5d34410 the wrapper saves options in r9 and errptr in rbx.
  It dereferences the DB handle and compares slot +0xe0 to the pointer
  at 0x64ed088. Independent RELATIVE records at that GOT word and
  0x64c83a0 both select 0x5d2d3e0. RTTI names StackableDB. Its forwarder
  loads [rsi+8] and calls the same slot at 0x5d2d403, matching
  utilities/stackable_db.h.
- Comparisons at 0x5d3443d, 0x5d34458, 0x5d3446f and 0x5d34486
  alternate rax and r8. Equality advances the receiver through +8,
  retaining the known function for the next comparison. Mismatches at
  depths 0/2 call rax, 1/3 call r8. Four equalities lead to an unchecked
  virtual call at 0x5d3449e. Four is the inline limit only.
- Assuming SysV AMD64 and the db/c.cc single-field wrappers, all five
  routes pass stack Status storage in RDI, receiver in RSI, options in
  RDX and batch in RCX. At 0x5d344a4 a nonzero first Status byte leads
  to 0x5d2e0e0 with saved errptr and Status address, consistent with
  SaveError. The helper internals and actual runtime receiver remain open.

## Replay

From the repository root with work/ present. Tested on macOS arm64 with
Python 3.12.14, Capstone 5.0.7 Intel syntax and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-local23-clang-sys-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The [log](offline.log) includes the 265-byte wrapper fingerprint.
Changing only the third slot displacement in memory to +0xe8 fails the
instruction check at 0x5d34468 independently of digest checks. Static
normal-path analysis only. No target execution, exception-path closure,
new byte credit or gate change. The ABI cannot establish which generator,
clang-sys version or build environment produced the target.
