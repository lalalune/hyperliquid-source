# RE-002 #3929 · alloy-rlp at the type 4 transaction boundary

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout baseline `e536c4575892d4577e5e725200d238b9cbed7f6d`. Static analysis only.

## Observations

The vendor inventory gives two unversioned files and build-provenance gives an
unversioned directory. Both paths resolve through R_X86_64_RELATIVE in this ELF.
The previous RE-002-i3929-alloy-rlp-vendor-census used 0.3.16, but its breakdown
assigns 32 FDEs to five other crates. RE-002-node115-rust-alloy-rlp-references
covers three different decode roots. Here the question is how native callers
size and emit the outer list.

A focused RIP-relative LEA search for header.rs location records led to three
533-byte callers at `0x172e060`, `0x2986a70`, `0x59f9d70`. No overlap with
byte-coverage.json windows at baseline and no exact starts found in seed-candidates.
The index supplied candidate FDE addresses. The verifier parses eight actual
.eh_frame entries, decodes their complete extents and checks local jump targets
against instruction boundaries. The log uses hex function-relative offsets for refs.

* At +0x12 and +0xd2 each caller calls through GOT 0x64df8b8 to 0x1428d10.
  That registered TxEip7702 length body branches from 0x1428f97 and 0x142902e
  to the encode.rs 409:9 accumulation location. At 0x1429040 it computes
  the outer list width, with carry at 0x1429062 going to encode.rs 354:5.
* In each caller the first result feeds the checked list total. Carry branches
  to +0x1cc (header.rs 170:9). A total equal to usize::MAX takes +0x1d9
  (alloy-consensus eip7702.rs 246:9) before the extra byte. All four locations
  feed GOT 0x64df520, registered add overflow panic 0x1681da0.
* The store at +0xc3 writes 04. The second result selects the short form below
  56 (OR c0), otherwise BSWAP and BSR select significant big-endian bytes.
  For nonzero n the skipped byte count is ((floor(log2 n) XOR 56) >> 3).
  The low byte of width minus nine gives f7 plus width. The +0x153 call
  appends through a 106-byte helper with a memcpy import and the same growth
  destination as its caller. The +0x165 call resolves to 0x1428460.
* Comparing native copies only, all three callers agree outside 17 four-byte
  call/RIP displacements each (465 bytes retained), as do the helpers outside
  two such fields (98 retained). Internal jumps remain intact. Raw hashes
  and all destinations are logged. The +0x158 data addresses and local
  helper addresses differ. No source relocations are treated as resolved.

## Interpretation and limits

This fits type 4 transaction preimage framing and a field encoder at 0x1428460.
The framing inference assumes stable length results. The packet does not
establish the field ABI, complete vtables, allocator, growth or unwind behavior,
runtime import binding, private modifications or reachability. No transaction
was signed or submitted. The 41 synthetic payload sizes compare the checked
instruction formulas against compiled public Header and list_length behavior,
including the 55/56 split, byte-width changes and usize overflow. They exercise
only the prefix and sizing, without allocating payloads or executing target code.

The census harness lock supplies all three archive hashes in replay.sh.
alloy-rlp 0.3.16 (MIT OR Apache-2.0, archive VCS record
`87cd1b72eddd24410b0cf782436ad3ea94262d05`, crates/rlp) and bytes 1.12.2
(MIT) compile with std, rustc 1.95.0, -O and checked arithmetic.
alloy-consensus 2.1.1 (MIT OR Apache-2.0) is a coordinate check only.
The independent probe models external field calls with an opaque stand-in
reference and is compiled to an object only. It differs at offset 4 before
any relocation and measures 426 versus 533 bytes. This build lacks the census
ThinLTO, allocator and full feature graph. The mismatch cannot establish a
fork. Exact target revision, features, lock and flags remain open. Zero
registerable source matches or gate changes.

## Evidence

From repository root with indexed target and Python dependencies as in offline.log,
populate work/rlp once with the pinned public archives using `bash "$p/replay.sh" --fetch`
after setting p below, or supply them offline. Only the synthetic Rust vector
program runs. The corruption control edits the second threshold in memory
after digest verification and requires rejection by the instruction check.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-rlp-proof
bash "$p/replay.sh" >work/rlp/replay.log
diff -u "$p/offline.log" work/rlp/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
