# RE-002 #3929 · Unix Timespec cleanup through libgcc_s on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reviewed base 35e1f98ed210f6f29a098700b47c42a10d8479a0. All addresses are ELF VAs.

## Coordinator candidate

Upgrade foundation/rust-std window node115-std-5c842e0
[0x5c842e0, 0x5c843a9). The std-census and byte catalogue record
149/201 raw and 137/137 outside 16 fields. The std-timespec-source rebuild
qualified two libc fields and explicitly left 14 open. This replay resolves
all 16, including those 14, and checks 201/201 without a mask. The 52
different bytes and 12 coincident bytes within operands all follow from
RELA expressions. Zero new extent. Keep ownership with Rust std.

## Observations

The node115-vendor-inventory inventory.json has no gcc entry.
RE-002-build-provenance/provenance-115.json and the ELF agree on the
Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 comment and libgcc_s.so.1 dependency.
The gcc-crtstuff-provenance startup objects and libgcc-provider ABI
comparisons leave package identity ambiguous. Here the caller is the
published Rust 1.95.0 x86_64-unknown-linux-gnu libstd object, pinned by
the std-census archive SHA-256 in verify.py. The location strings include
rustc commit 59807616e1fa2540724bfbac14d7976d7e4a3860. No rebuild or runtime
execution. The log includes the unlinked section hex and object hash.

* Decoding from FDE 0x1049428 finds a call at 0x14e5af1 with edi=1.
  The destination FDE 0x13cc9e0 covers exactly 201 bytes. Its zPLR CIE
  points indirectly to rust_eh_personality. Its LSDA at 0x3ff0d8 matches
  the object's complete 40-byte exception table.
* The libc.so.6 GLOB_DAT slots select clock_gettime@GLIBC_2.17 and
  __errno_location@GLIBC_2.2.5. Separately, the libgcc_s.so.1
  _Unwind_Resume@GCC_3.0 JUMP_SLOT at 0x64ee178 selects a unique
  RIP-relative PLT stub at 0x63f0a50. The PLT32 expression at +0xbf
  predicts ad c6 76 00 for the call at 0x5c8439e.
* For each PC32, PLT32 or GOTPCREL field the verifier compares
  destination + addend - field VA as signed little-endian i32.
  It takes helper placements from full symbol rows in docs/PROGRESS.md
  (std-assert-link, sysroot-call-link, sysroot-thin-link, std-files-link,
  std-vtable-link) and finds the core GOT slots by unique RELATIVE addend.
  It relies on those existing peer proofs. It never uses caller operand
  values to select destinations.
* The unwrap message occurs 96 times. Concatenating object literals
  149, 150, 153 and 154 in section order gives one hit, placing the
  message at 0x949294. Unique RELRO matches require both object bytes
  and the independently resolved pointer relocations. They distinguish
  time.rs locations 103:58 and 101:68, the invalid timestamp record,
  and the error vtable with drop and Debug slots.

## Interpretation and limits

The unsigned nanosecond check against one billion and clock failure
branch reach distinct unwrap calls. The first two LSDA ranges route them
to +0xaf and +0x9b respectively. Each saves rax in rbx and drops the
stack error via 0x5c74b90. One jumps and one falls through to +0xbb,
restoring the exception into rdi before resuming. The drop ranges have
separate panic_in_cleanup pads at +0xc3 and +0xa9. The last LSDA range
has no local landing pad and contains both resume and the latter-in-code
panic call. This establishes static cleanup wiring. Actual clock results,
runtime unwinder selection, local provider forks, historical link flags
and full node equivalence remain unknown.

## Offline replay from repository root

With Rust 1.95.0 installed, GNU ar/readelf, Python, pyelftools and Capstone
(versions in offline.log), run the packet checks below. The verifier also
requires rejection of independent low-bit corruptions in the resume field,
location field and cleanup instruction on disposable input copies.

```sh
set -e
p=research/work-items/RE-002-node115-dep-native-libraries-gcc-proof
python3 "$p/verify.py" >work/gcc-replay.log
cmp "$p/offline.log" work/gcc-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only this note, verifier, offline output and their manifest change.
Base make doctor passed. Base make verify timed out during packet checks
on the first attempt and passed on retry (16,181 manifests). Integration
suite and registration remain with the reviewer.
