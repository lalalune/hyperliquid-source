# RE-002 #3929 · openssl-sys initialization in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base `9228a69fadf2d3badc918016d2f1c26ffce01662`.

## Caller evidence

Six decoded callers prepare the same 64-bit value `0x280000`. Each tests
the word at 0x64fdfb4 (file value 3), branches on nonzero to construct
two levels of stack references, and passes the same state, zero, closure
pointer, table and source location to the indirect call. The return jump
rejoins the zero-state path. [Offline output](offline.txt) lists each
FDE, store, branch destination, table reference, call and continuation.
The cross-reference census covers RIP-relative `lea rcx` to this table.
Other address materializations and runtime reachability remain open.

The previously uncovered FDE [0x475c2e0, 0x475c7f1) tests byte
[r13+0x43] at 0x475c3cd. Zero skips to 0x475c41d. Nonzero enters this
initialization sequence, rejoining at the X509_STORE_new call at
0x475c3eb. The region includes SSL_CTX_set_cert_store at 0x475c417.
The field's source name and surrounding function identity remain unknown.
This is a caller lead for the coordinator. Five other callers have
catalogued ThinLTO windows. No new full window or gate is claimed.

The call slot 0x64df9f0 resolves by RELATIVE relocation to 0x5c87d50.
The helper saves RDX and RCX, reloads them as RDI and RAX and calls
[RAX+32] at 0x5c87e44. Table 0x64bd1d0 therefore selects 0x5baec70.
The adjacent +24 slot points to 0x5baeca0. Both callbacks take the
captured pointer, clear its slot and on the non-null edge dereference
the options into RDI, zero ESI and tail-jump through 0x64ec0e8.
The versioned GLOB_DAT import is OPENSSL_init_ssl from libssl.so.3.
The helper observations cover selected instructions, without a proof
of all synchronization or unwind paths.

## Source qualification

RE-002-node115-vendor-inventory lists only src/lib.rs. RE-002-build-provenance
reports one unversioned directory at 0x43b1c1. That offset is 29 bytes
into the 60-byte file name referenced by the relocated location at
0x64bd1b8, line 145 column 14. The connector packet already reports
this coordinate and both 43-byte bodies. The new evidence links the
caller arguments through the actual dispatch slot to the native import.

The MIT openssl-sys 0.9.109 source at src/lib.rs lines 137–148 and
src/ssl.rs lines 644–646 explains the value as LOAD_SSL_STRINGS
(0x200000) plus NO_ATEXIT (0x80000). The pre-ossl111b branch's
0x200000 alone disagrees with all six stores. The compiled standalone
init has its own stack frame and stores at [rsp], unlike the inlined
node sites. This supports the Once interpretation and flag choice.
Multiple releases can share this code. A private fork, exact historical
lock, headers, feature set and deployed provider build remain unresolved.

The replay uses the two archive checksums in
RE-002-node115-openssl-connector-link/probe/Cargo.lock. It compiles
libc 0.2.191 and openssl-sys directly with the OpenSSL 3.0 cfg subset
from build/cfgs.rs, without build scripts, linking or execution.
For each callback it applies GOTPCREL, PC32 and GOTPCREL at offsets
25, 33 and 39 using the node's import slot, panic location and panic
helper slot. All 43 bytes then agree without masking. This comparison
assumes those layout bindings. Panic data and helper equivalence remain
open. The two identical unrelocated bodies alone cannot distinguish
their roles. The verifier checks actual PC-relative FDE start and range
fields at indexed records, then decodes the bodies with Capstone.

## Offline replay

Use the Linux AMD64 tool versions in offline.txt, an existing #115 FDE
index and the two cached crates.io archives. An optional argument to
build.sh selects the archive directory. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-openssl-sys-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" > work/openssl-sys-replay.txt
diff -u "$p/offline.txt" work/openssl-sys-replay.txt
```

The three controls alter the decoded input after digest validation.
They remove NO_ATEXIT, redirect the table reference and move the
continuation by one byte. Each must fail the caller check.
