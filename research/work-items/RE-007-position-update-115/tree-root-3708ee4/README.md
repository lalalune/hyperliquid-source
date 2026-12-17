# RE-007 #3916 risk | First promoted position through leaf reuse

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At base 7453b0b39b790a052f7769609325b919c98ba6fa a missing root stopped
the update. Independent MIT Rust in src/node115-position-transition/src/tree.rs
now offers upsert_growing for offline images, preserving upsert for fixed storage.

## Reproduce

Run from repository root with the locked crate and tools in [offline.log](offline.log)
using `bash research/work-items/RE-007-position-update-115/tree-root-3708ee4/replay.sh`.
Static ELF decoding and synthetic Rust inputs only. No dependency changes.

## Evidence and interpretation

ELF VA minus 4096 gives text file offset. See log for enclosing FDEs,
bytes and relocation. Null at 0x3cd2879 takes 0x3cd2908, emitting a
vacancy with a header but zero leaf. Model the descriptor copy from
0x3cd945c directly, leaving the unused slot unspecified (zero in replay).
0x3708e99 then branches to 0x3708ee4. The indirect call via 0x64df480
requests 808 bytes. Model successful allocation by appending zero-filled
storage at an aligned offset. Target writes null parent and zero node
length, installs the root and clears height before storing length one,
key and four vectors. INC at 0x3708f6c increments the existing total.
Returning through the nonzero leaf path defines marker dword 2.
The Rust implementation reuses normal insertion after root initialization.

## Comparison and limits

The sibling search decoder propagates selected instructions against a
synthetic image. Compare the whole image and 64-byte result after each
operation, with zero initial result bytes. Twenty sequences each insert
eleven keys then replace in reverse order. Ten permutations per starting
total include zero and unsigned maximum keys. All-ones starting totals
stress wrap outside valid invariants. All 440 steps agreed (397760 bytes).
Both allocation-size and saturating-count mutants failed. See log for
dev and release tests. No allocator internals, OOM, uninitialized-byte
guarantees, compiled comparisons, masks, registration or gate claimed.
Next resolve the twelfth distinct key and new internal root.
