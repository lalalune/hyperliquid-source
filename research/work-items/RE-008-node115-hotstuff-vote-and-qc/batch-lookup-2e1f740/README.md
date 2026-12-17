# RE-008 #3926 consensus physical batch lookup and vote handoff

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 073eaed4cf437c70a624033d4caa7239c89c38fd. Independent MIT Rust.
Rust alloc retains MIT OR Apache-2.0.

## Evidence

Change types: non-ui
Proof of change: the previous vote caller consumed size maps only. HotStuffVoteState::try_vote_from_store now takes both physical collection variants and resolves backing sizes only after both exclusions.
Test results: 75 consensus tests passed including 324 caller cases. Two identical builds. All 1523 target byte mutations detected. make verify and make catalogue-check passed on this working tree during development.
Runtime logs: before.log, after.log and trace.log. Static ELF reads and synthetic Rust fixtures only.

## Reproduce

From repository root. Cargo.lock unchanged. Versions and flags in trace.log.
The comparison reads saved results by default. Initial capture used --emit.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/batch-lookup-2e1f740
for variant in probe split; do
 rustc +1.95.0 --edition=2024 --crate-type lib -O --emit=obj "$p/$variant.rs" -o work/negative.o
 nm -S -C work/negative.o
done | diff - "$p/before.log"
python3 "$p/compare.py" | diff - "$p/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```

## Target and reconstruction

See ../vote-batch-fallback/trace.log for the caller xrefs at 0x2e07db3 and
0x2e08156 and complete lookup disassembly. trace.log here includes all three
FDEs, bytes, and the ELF memcmp slot. The lookup tests the high-bit-only
sentinel for each tree. Primary and fallback tree nodes have length at
+0x532 and +0x482 and child arrays at +0x538 and +0x488. Their values
advance by 88 and 72 bytes. Deque hits use a logical bounds check then
head addition and conditional capacity subtraction. Strides are 120 and
104 with returned offsets 48 and 32. Both return a common 72-byte view.
The size path follows its +56 word then +32. The Rust projection represents
that word as an opaque handle. Sorted unique keys and valid layouts are
assumed. No claim about ownership, raw memory decoding or map population.

The caller test crosses four storage pairs with 81 keys each. The rings
wrap after one row. Both trees contain internal nodes. Primary hits
shadow oversized fallback values. A fallback ancestor is available but
uncharged, and its reuse rejects before size resolution. Key 9 misses
even though the logical fixture has it. Check the two Rust call paths in
src/node115-consensus/src/voting.rs and tests/vote_batches.rs.

## Comparison and limits

The integrated L1Map probe inlined searches (1541 bytes). Splitting calls
while projecting the primary field after the map lookup gave 629 bytes.
The final voting/batch_lookup.rs projects that field inside each variant.
compiler.hex contains only rustc object sections. bodies.json records
decoded offsets, symbols, destinations and SHA-256 values.

* 0x2e1f740..0x2e1f9a5 remains unmatched, 611 compiler versus 613 target
  bytes. No aligned-byte credit. At 0x2e1f964 the target copies r12 into
  rax and adds [rax+0x1f8] to rdx. Rust uses [r12+0x1f8] directly.
  Both immediately clear eax. The diagnostic verifies these operand
  forms, seven crossing jump destinations and four relocation targets.
  Other bytes must agree exactly. This check does not mask the mismatch
  for registration.
* 0x24c87d0 and 0x24c4f90 each match 435/455 raw and 455/455 after
  verifying five four-byte GOTPCREL fields apiece against 0x64dfb50.
  The caller's two PLT32 fields point to those exact sections in order.
  Its two GOTPCREL fields use the same memcmp slot. All addends are -4.
  Existing foundation rust-alloc registrations cover both searches.
  No duplicate registration, dynamic libc identity or full gate requested.

Next trace the missing-batch handoff at 0x2e07f73 into 0x2e20050.
