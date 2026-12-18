# RE-008 #3928 · How does the validator set combine the two iterators?

Staking dependency closure. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea08a19031 and the [profile signer packet](../RE-008-staking-profile-signers-3dc9ec0/).
Static analysis. Addresses are half-open ELF VAs in .text, file offsets
lower by 0x1000.

## Observations

[Batch 23](../RE-008-node115-staking-identity-batch-23/) matched
0x3c3a290..0x3c3a3eb using an opaque collect_set. The call at
0x3c3a3d8 enters 0x451d300..0x451d48b (FDE 0x12a9ebc).
The callee copies 144 bytes at 0x451d31e, then calls
0x3dd08a0..0x3dd0d63 (FDE 0x126e3d4) at 0x451d32c.

* At 0x3dd08bf the collector asks 0x37c5980 for the first address.
  On exhaustion it writes tag 2 to the first iterator and uses the
  second descriptor at +72. Tag 2 there selects ring iteration over
  112-byte rows and tag 3 terminates. The tree path calls 0x37c8560
  at 0x3dd08ea. Both sources feed the loads at 0x3dd0940 and
  0x3dd0947 from RAX and RAX+16.
* After the first copy, 0x3dd0aa4 transfers the iterator state. Calls
  at 0x3dd0b0b and 0x3dd0b37 repeat the two steps. Ring rows advance
  by 112 at 0x3dd0b79. Output advances by 20 at 0x3dd0afd.
  Capacity growth reaches 0x43bd910 at 0x3dd0ad1.
* The set caller branches on zero, one and at least 21 rows. It calls
  short sort at 0x451d42c, otherwise the long sort through slot
  0x64e4e08 for lengths above 20. The nonempty path allocates a
  232-byte tree node and calls 0x3547170 at 0x451d3be.

## Interpretation and compiled comparison

The [probe](probe.rs) models the extra addresses at state +0x2d8 and
the profile map at +0xd0. The result is their ordered key union.
The profile tree step also occurs in the restore projection. Here the
key comes from RAX. Restore instead uses the signer at RDX+60.
Each iterator in this build clones addresses before chaining them.

Two independent builds agree for the five complete bodies below.
Numbers count equal raw positions, then equal bytes with all compiler
fields resolved. Only the first two are new. Both are conservatively
charged to rust-alloc. No first-party or gate credit.

| ELF VA | Raw | Placed | Fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x451d300 | 355 | 395 | 10 | 28 |
| 0x3dd08a0 | 1176 | 1219 | 11 | 24 |
| 0x3c3a290 | 344 | 347 | 1 | 0 |
| 0x436ebb0 | 234 | 238 | 1 | 0 |
| 0x43bd910 | 130 | 142 | 3 | 0 |

[census.json](census.json) records all raw and placed bodies, hashes,
ELF fields, symbols, target frames, unwind bytes and controls.
[bodies.bin](bodies.bin) contains the two unplaced sections in table
order. The verifier follows object symbols through the complete call
chain. PLT32 and GOTPCREL use S+A-P with addend -4, direct address
or GOT slot respectively. No other masks. Both new bodies are unique
even outside these fields. CIE personality, frame references and LSDA
links are checked separately from equal CFI programs. The LSDA bytes
at 0x33dc4c and 0x30e154 match. The checker resolves the relative
slots and verifies memcpy, memcmp and resume imports. No vtable
dispatch or literal load observed in the new pair.

## Controls and remaining gaps

Copying once after chaining leaves both unplaced caller bodies unchanged
and yields 1191 bytes for the 1219-byte vector collector. This isolates
a difference invisible in the caller-only comparison. Swapped iterator
destinations, shifted addresses, short and long bodies, every individual
byte mutation and each shifted binding are rejected. The 180 authored
cases exercise ring wrap, both trees, empty and overlapping sources,
unrelated signer values, growth boundaries, 19/20/21 and 63/64/65.

In this build the two next functions are 502/534 and 508/540 bytes,
bulk_push 1753/2121 and finish_grow 349/233. The borrowed iterator
types and profile padding constrain layout only. Original source syntax,
long sort, allocator and unwind runtime, transitive helpers and global
layout remain open. Next compare the shared 32-byte tree step gaps at
0x37c5980 and 0x37c8560 with the separate tree-step witnesses.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3 and pyelftools 0.33. The checker reuses the MIT bridge.rs
and build helpers of the signer packet. The probe uses std, no Cargo
graph. ThinLTO with 16 units, import limit 50, opt-level 3, PIC,
overflow checks and saved objects with linking disabled. Exact commands
in compare.py and census.json. Only the independent system-allocator
test runs. Use --write to regenerate the JSON and binary.

```sh
p=research/work-items/RE-008-staking-validator-union-451d300
mkdir -p work
python3 -B "$p/compare.py" >work/validator-union.log
cmp "$p/offline.log" work/validator-union.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_node115_staking_identity_batch_23.py
objdump -d -Mintel --start-address=0x3c3a290 --stop-address=0x3c3a3eb artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x451d300 --stop-address=0x451d48b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3dd08a0 --stop-address=0x3dd0d63 artifacts/node/115/hl-node
```
