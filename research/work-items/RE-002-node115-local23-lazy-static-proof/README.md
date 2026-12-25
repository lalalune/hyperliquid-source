# RE-002 #3929 · lazy_static and the checkpoint error output

Storage, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment revision `67e4c2e9fbab12b463dc5025c96ea566b0611673`.
The shared checkout reached `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582`
with empty git diff for src/node115-db between those revisions.

## Build ownership

Under src/node115-db the rocksdb-checkpoint patch and lock resolve rocksdb
0.21.0 through librocksdb-sys 0.11.0+8.1.1 to build dependency bindgen
0.65.1 with runtime loading. Its lazy_static 1 dependency resolves to
vendor/lazy_static-1.5.1 (MIT OR Apache-2.0). In src/lib.rs the macro
creates a static Lazy inside deref. With spin_no_std off, src/inline_lazy.rs
stores the value in a Cell under Once.

In bindgen lib.rs, Bindings::generate calls ensure_libclang_is_loaded.
An already loaded thread returns immediately. Otherwise the LIBCLANG
initializer loads and retrieves an Arc. clang-sys 1.9.1 src/link.rs keeps
the current handle in thread-local LIBRARY. The shared lazy value retains
a clone and set_library installs a clone in the calling thread.
For x86_64-unknown-linux-gnu without ROCKSDB_INCLUDE_DIR the vendored
build.rs copies checked-in bindings and returns before this generation
call. The build graph alone gives no evidence of execution of that initializer.
No lazy_static linkage or version in #115 is established.

## New caller evidence

The RE-009 checkpoint-properties staging-cleanup study already identifies
the native dispatch and error test. Here the question is how the fourth
argument survives dispatch and which pointer the caller releases.
Addresses are ELF VAs. The verifier reads three FDEs directly and prints
their complete unmasked body hashes and selected instruction ranges.

* The generated rocksdb_checkpoint_create declaration ends in u64 and
  char **. At 0x1696efa the caller zeros [rsp+0x38], passes its address
  in rcx and clears edx. At 0x5d342bc the wrapper saves rcx in r12 and
  rdx in rbp. The virtual call at 0x5d34301 gets rsp as hidden Status
  storage, the inner object in rsi, a temporary string address in rdx,
  the flush size in rcx and zero in r8. This interpretation assumes
  SysV AMD64 and follows rocksdb/db/c.cc.
* A nonzero first Status byte sends saved r12 and rsp to 0x5d2e0e0.
  The old pointee is conditionally freed, skipped for this null input.
  At 0x5d2e11d strdup supplies rax for the store through rbx at 0x5d2e125.
  The caller reloads the output in its own r12 at 0x1696f17. Null takes
  0x1696f77 and bypasses error conversion.
* Non-null goes through strlen and 0x141ca00 with output at rsp+0x10.
  The caller compares the first returned word to the signed-minimum marker.
  Unequal takes 0x1696f89 and retains the returned pointer. Equal with
  positive length takes the allocation and memcpy path. Zero length
  takes 0x1696fb9 and selects (0,1,0). On ordinary completion all three
  reach 0x1696fc4, pass the original r12 to free via 0x64e20d8, then
  store rbp, r14 and r13 into the result at offsets 0, 8 and 16.
  The native helper's free PLT slot 0x64ee1f8 and this GLOB_DAT slot
  both name dynsym 59.

Owned and borrowed string interpretations follow rocksdb src/ffi_util.rs
from_cstr and error_message plus the observed branches. The conversion
helper's full semantics, allocation failures, unwinding, actual runtime
bindings and target build graph remain open. No catalogue equivalence,
new coverage or acceptance gate is claimed.

## Offline replay

Run from the repository root with Python 3 and pyelftools (tested 3.12.14
and 0.33, initial inspection with GNU objdump 2.47.20260726 -d -Mintel).

```sh
p=research/work-items/RE-002-node115-local23-lazy-static-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Source verification hashes concatenated binary SHA-256 digests in source()
call order. After authentication the same edge and branch checks reject
local instruction copies redirecting the final free to strlen and inverting
the null-output jump. No target execution or modification.
