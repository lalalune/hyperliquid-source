# RE-002 #3929 · hybrid-array at the #115 block-buffer boundary

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned base `05ed4f97e01f3b21b959296eddf72500277a5f24`, checkout observed
at `67e4c2e9fbab12b463dc5025c96ea566b0611673`. The two array and buffer
source pairs and the SHA-512 rebuild packet had no diff between those revisions.

## Question and result

Can either independently vendored hybrid-array buffer preserve the caller's
cursor representation and block-count call sequence without adaptation?
Both tested eager buffers preserve the logical cursor across 321 message
lengths. Neither preserves the physical cursor or the extra zero-count call
for lengths 64 through 191. Lazy buffering also changes when exact fills
are consumed. This excludes direct substitution of these concrete buffers
at this boundary. It does not identify hybrid-array anywhere in the ELF.

## Static observations and derivation

The earlier RE-002-node115-dep-vendored-crates-sha2-0-9-9-proof and
RE-002-node115-dep-vendored-crates-block-buffer-0-9-0-proof identify the
verify caller and Engine512 update. The new comparison follows the cursor
across all three state copies to determine which message lengths expose
the callback difference. All addresses below are ELF virtual addresses.

* The caller saves RCX at rsp+8. At 0x169bde5 it clears eight bytes at
  rsp+0xf0, exactly +0xd0 from the initial state at rsp+0x20. RBX comes
  from relative relocation 0x64e2150. Calls at 0x169be05, 0x169be2f and
  0x169be52 pass lengths 32, 32 and saved RCX. Each is followed by a
  224-byte memcpy through 0x64df508. Stack offsets move from 0x20 to
  0x120 to 0x200 and back to 0x20 before finish at 0x169be6a.
* Update reads a qword at +0xd0, immediately past the 128 bytes at +0x50.
  Its short path adds input length and stores at 0x5c5f764. Thus the
  third call enters with 64 bytes pending. At 0x5c5f6c0 subtraction and
  unsigned JAE include equality. Below 64 the cursor becomes 64+n.
  Otherwise the nonzero-position path clears the cursor, passes one block
  at 0x5c5f722 and jumps to 0x5c5f72f. The call at 0x5c5f73c passes
  (n-64)>>7 even when zero. The final cursor is (n-64)&127.
* These are static predictions assuming ordinary SysV register preservation,
  valid inputs, initialized length, returning helpers and no clobber of the
  buffer by the state helper. Counts describe call arguments only. A zero
  argument does not establish any block processing or output difference.
* The verifier reads PC-relative FDE starts and spans, checks the selected
  instructions and relocation slots, and independently compares the update
  body with the published-crate rebuild indexed by
  `research/byte-windows/dep-p20-sha512-engine.json`. Both hashes and
  all 36 raw difference offsets are logged. Only the 13 recorded four-byte
  PC32, PLT32 or GOTPCREL fields are excluded from the 256-byte comparison.
  This rechecks an existing attribution, with no new byte credit.

## Independent source comparison

Under `src/node115-db/vendor` the probe pairs hybrid-array 0.4.15 with
block-buffer 0.12.1. Under `src/node115-l1-block-number-precompile/vendor`
it pairs 0.4.16 with 0.12.2. Both buffer manifests request hybrid-array
0.4. Both trials explicitly use the latter tree's typenum 1.20.1 with
const-generics. These are local source experiments, with no Cargo resolution
or inference that the node or either independent component built that graph.

In each hybrid-array src/lib.rs, Array is transparent over the associated
array type. Both block-buffer src/sealed.rs files use Array::slice_as_chunks,
store eager position in the final array byte and use a separate u8 for lazy
position. Their src/lib.rs digest_blocks skips empty bulk slices. The native
MIT probe checks sizes and records every callback for the same 32,32,n
segmentation with synthetic bytes. The log shows cursor/counts for selected
boundaries. At n=64 the target predicts 0/[1,0], eager yields 0/[1] and
lazy yields 128/[]. No hash primitive or captured executable runs.

## Replay and limits

From repository root with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel),
pyelftools 0.33 and installed rustc +1.95.0 (59807616e), tested on macOS
arm64. The script builds native rlibs serially with rustc and runs only
the independent probe in temporary work/ directories.

    p=research/work-items/RE-002-node115-local23-hybrid-array-proof
    python3 -B "$p/verify.py" >work/recheck
    diff -u "$p/offline.log" work/recheck
    (cd "$p" && shasum -a 256 -c MANIFEST.sha256)

In-memory controls change JAE to JA at 0x5c5f6c3 and shorten the second
memcpy to 208 bytes at 0x169be39, excluding the cursor. Both fail decoded
operand checks independently of the file hash. Other versions, adapters,
other consumers and exact target graph remain unresolved. A distinct
target caller with a positive array-specific source binding would be needed
for ownership. No gate, runtime or whole-build claim.
