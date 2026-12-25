# RE-002 #3929 · Who owns the #115 loader calls?

Component `vendored-crates`, local23-libloading. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582`. Shared checkout
subsequently observed at `96123f3d0b4046c625a70361732835c35dad9207`.
Git diff between these revisions was empty for `src/node115-db/vendor`
and `artifacts/node/115`.

**Finding.** All three direct dlopen calls in the scan belong to a RocksDB
PosixEnv method. Its returned object, lookup and destruction agree on a
handle at +0x28. The loader imports give no positive evidence for either
libloading 0.8.8 or 0.8.9 as a target dependency.

## Independent source comparison

Under `src/node115-db/vendor`, `libloading-0.8.9/Cargo.toml` identifies
ISC source. The optional runtime feature in clang-sys-1.9.1 uses
Library::new and get in src/link.rs. The safe wrappers delegate to the OS
implementation. On Linux x86-64 the Unix default open uses LAZY | LOCAL
(1 | 0). Explicit open permits other flags, so the flag alone cannot
identify the caller. For a pointer-sized symbol, Unix get clears dlerror
before dlsym. If dlsym returns null and dlerror yields no description,
the Linux get_singlethreaded path returns Ok with a null symbol.
This is a source comparison only. Feature selection and build-host
execution remain unknown.

The independent discriminator is the target's null-result path below.
The matching C++ reference is librocksdb-sys-0.11.0+8.1.1/rocksdb,
env/env_posix.cc lines 104–125 and 247–290, plus include/rocksdb/status.h.
The log gives SHA-256 and marker lines for each source input.

## Target evidence

Coordinates are ELF VAs before load bias. Interpret registers under SysV
AMD64 and RTTI under the Itanium C++ ABI. Method names are inferred from
RTTI, field access and source. The two ranges below come from PC-relative
.eh_frame records with CIE 0x13d7108. Hashes cover raw ranges without masks.

* PosixEnv address point 0x64cea10, zero-based slot 45 at 0x64ceb78,
  relocates to 0x5fe30e0 (FDE end exclusive 0x5fe464f). The length at
  [rdx+8] selects the empty-name case. Calls at 0x5fe3131, 0x5fe3845
  and 0x5fe3bd1 pass respectively NULL, [rsp+0xb0] and [rsp+0xf0],
  each with ESI=2 (NOW). The latter two fit the library-name and
  search-path cases. The proof samples their construction blocks and
  leaves path normalization and exceptional edges open.
* Each success sequence requests 0x30 bytes, installs 0x64ce900 and
  stores the saved result (rbp, rbp, r12) at +0x28. RTTI identifies
  PosixDynamicLibrary with base DynamicLibrary. On the empty-name path
  the saved R8 output receives the object and control block at offsets
  0 and 8. The counted pointer at 0x64cecc8 has slot 2 targeting
  0x5fe1fc0, which follows +0x10 to the object. That path and both
  destructor entries load +0x28 for dlclose. Name reads +8.
* Slot 3 at 0x64ce918 selects [0x5fe2040,0x5fe2202). The inferred
  LoadSymbol ABI has Status storage in RDI, this in RSI, string reference
  in RDX and void** in RCX. After clearing dlerror, dlsym receives the
  handle and string data. The store through saved RCX precedes the null
  test. Non-null clears the status code. Null calls dlerror again.
  A missing description skips strlen and still reaches the 22-byte
  "Error finding symbol: " prefix on the normal path. ESI=1 at
  0x5fe2171 reaches the byte store from SIL at 0x61cf695, consistent
  with kNotFound even when the description is absent.
* The remaining dlsym calls resolve __pthread_get_minstack with handle
  zero and pthread_create twice with handle -1. Their symbol arguments
  are fixed by RIP-relative data references. No enclosing crate identity
  is inferred for those three sites.

The verifier scans all .text byte positions for E8/E9 rel32 to the four
PLT entries and FF15/FF25 RIP-relative references to the five dynamic
slots. It checks all 13 hits against caller instructions, finding 3 opens,
4 lookups, 3 error queries and 3 closes. This bounds the result to these
encodings. Register-indirect calls, static copies, build-only dependencies
and runtime reachability remain open. A next question is whether any live
Env dispatch invokes slot 45. No build, catalogue comparison, byte credit
or milestone change is claimed.

## Offline replay

From the repository root with work/ present. Tested on macOS arm64 with
Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 (x86-64 Intel syntax).
No target execution. The two in-memory controls independently change the
handle displacement to +0x20 and redirect slot 3 to Name. Both fail the
original semantic checks after digest verification.

```sh
p=research/work-items/RE-002-node115-local23-libloading-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
