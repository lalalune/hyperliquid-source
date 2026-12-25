# RE-002 #3929 · SST selector 3 writer unwind placement

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout `2dcdda41af4ee4f4c55ef76c163a98081b025f36`. New probe and verifier are MIT.

## Finding

The checksum call in the block writer shares a cleanup with both append calls.
Its landing pad continues in a separate, lower-address FDE. The cleanup
belongs to the writer even when selector 3 takes the streaming XXH64 path.
The dispatcher has no LSDA of its own. This places an exception edge beyond
the previously documented normal returns in
`re-002-node115-xxh64-streaming-115` and
`re-002-node115-checksum-115/type4-writer-i18051`.
Names follow the prior RocksDB attribution. All addresses below are ELF VAs.

* At 0x60e730a the writer loads length and data from the slice at RBP,
  sign-extends R12B into ECX and loads the selector from [RBX+0x580].
  Call 0x60e7325 reaches 0x616bd60. For DIL=3 the branch at 0x616bd7a
  reaches 0x616be28. The six direct calls in offline.log include two
  updates to 0x61db1d0. The second takes one byte at RSP+12, saved from
  CL. The digest passes through EBX as a low word of 32 bits, then the
  writer keeps EAX in R12D for the store at RSP+0x84.
* FDE 0x14089b0 points to LSDA 0x424184. With omitted LPStart and type
  table and ULEB128 call sites, row two covers [0x60e72eb,0x60e739d).
  Its nonzero landing offset 0x5f0 and zero action select cleanup only.
  At 0x60e77f0 the pad saves RAX in RBX and jumps to 0x60e7188.
  FDE 0x1408a04 there agrees with the writer on CFA=RSP+208 and on
  RIP, R15, R14, R13, R12, RBP and RBX at successive negative eight-byte
  offsets. At all six selector 3 calls, dispatcher FDE 0x101a14c instead
  uses CFA=RSP+48 with RIP, R12, RBP and RBX saved.
* The cold path passes RSP+0x40 to 0x5d50030. On the stack guard success
  path RBX becomes RDI for 0x60e71a8. Its PLT jump uses slot 0x64ee178,
  resolved by the ELF JUMP_SLOT relocation to `_Unwind_Resume`.
  Cold LSDA 0x4241db covers exactly that five-byte call with no pad.
  This is static cleanup metadata under the x86-64 SysV and GCC exception
  conventions. Whether a hash call can throw and the precise type of the
  cleaned object remain unknown.
* Changing byte 0x424191 from f0 to e4 in a private LSDA copy preserves
  the row extent and selects another valid pad at 0x60e77e4. Its jump
  reaches 0x60e71b2. The cold destination check rejects this after the
  initial digest check, independently of any file hash mismatch.

## Source boundary

`src/node115-db/Cargo.toml` pins MIT `vendor/twox-hash-2.1.5/Cargo.toml`.
The independent reader in `src/block_reader/stored_block.rs` under that crate
uses seed zero and one tagged slice for selector 3. In the vendor's
`src/xxhash64.rs`, oneshot processes lanes directly while write buffers
partial lanes across calls. The native probe builds only the xxhash64
feature and compares those two source APIs at 11 payload lengths around
lane and stripe boundaries for every tag. All 2,816 low-32 comparisons
agree, including 31 bytes plus ff yielding d3d0feaa. This checks the
split input convention only. No target execution, Rust crate identity,
target version, linked graph, byte equivalence or gate completion follows.
The three raw FDE-range hashes come directly from the pinned ELF without
masking. No catalogue match or rebuilt object comparison is used.

## Offline replay

Run from the repository root with an existing work directory, Python 3,
pyelftools 0.33, Capstone 5.0.7 and installed native Rust 1.95.0.
Only the independently compiled probe runs. Temporary builds stay in work.

```sh
p=research/work-items/RE-002-node115-local23-twox-hash-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
