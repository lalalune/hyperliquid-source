RE-007-node115-dex-registry-asset-flags
=======================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: two complete FDEs (2 x 611 B = 1,222 B), newly registered, are reproduced
relocation-qualified by one function compiled with rustc 1.95.0 (cargo release, opt-level 3,
overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as global allocator):

| FDE | Bytes | Copy | Raw-equal / reloc bytes |
| --- | ---: | --- | --- |
| 0x2c42360..0x2c425c3 | 611 | first CGU copy | 557 / 56 |
| 0x55a27e0..0x55a2a43 | 611 | second CGU copy (same compiled body) | 564 / 56 |

All non-relocation bytes are equal in both windows (rebuild.py, offline.log).

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: a clearinghouse slice (pointer, length; 0x510-byte elements) and a pointer to a 32-byte moved value.
  All four words are loaded before the variant test. A first word of i64::MIN (neg/jno) selects the B-tree
  variant (root, height, length at +8/+0x10/+0x18). Any other value is a VecDeque (capacity, buffer, head, length).
- One loop serves both variants. The B-tree side calls 0x24441a0 (IntoIter::dying_next) and reads the key at leaf
  +8 + 8*i and the byte value at leaf +0x64 + i. The VecDeque side pops 16-byte (u64, u8) elements from the front.
  Its buffer is freed with sdallocx(ptr, cap*16, 0), and the rest of the B-tree is drained by repeated dying_next
  calls. The unwind path drops the iterator through 0x2c859e0.
- For each (asset, flag): pdi = asset / 10000 (multiply by 0x346dc5d63886594b, shr 11). pdi >= slice length
  panics with error 0x156. On success the 0x156 temporary is dropped through 0x44e0810.
- If clearinghouse +0x50 equals pdi and asset - pdi*10000 (unchecked) is below the entry count at +0x10, the byte
  at +0x1c of entry (asset - pdi*10000) (32-byte entries, buffer at +8) gets the flag. Otherwise error 0x64 with the
  asset as payload is built and dropped through the local drop glue 0x2c94f00, and the loop continues.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The collection is modelled as enum Coll { Deque(VecDeque<(u64, u8)>), Map(BTreeMap<u64, u8>) } with an enum
  iterator whose next() dispatches per variant. The VecDeque capacity niche makes i64::MIN the map tag.
- The collection is moved out of a field of a by-value argument (for .. in upd.coll). That copy is what loads all
  four words before the variant test. Passing the collection itself compiles to 627 B (neg_direct_param).
- The entry index is asset % 10000. A checked asset - pdi*10000 compiles to 628 B (neg_checked_index).
- The lookup returns Result<&mut Entry, L1Error> with a lazily built Err(0x64(asset)), and the caller ignores it
  (if let Ok). The 0x156 lookup uses ok_or(..).unwrap().
- The error enum stand-in needs 16-byte alignment to give the target's frame (0xc8, iterator at rsp+8, error slot
  at rsp+0x50). An 8-byte-aligned stand-in compiles to 593 B (neg_align8). The real error type's layout is not
  otherwise checked.

Unknowns
--------
- What the function is called and what the flag means. The real element types (u8 or bool, u64 or a newtype) and
  why one function exists in two CGU copies.

Negative source shapes (rebuild.py --source-negatives, offline.log)
-------------------------------------------------------------------
| Shape (--cfg) | Compiled length | Result |
| --- | ---: | --- |
| neg_align8: 8-byte-aligned error stand-in | 593 | DIFF |
| neg_checked_index: asset - pdi*10000 with overflow check | 628 | DIFF |
| neg_direct_param: collection passed directly | 627 | DIFF |

rebuild.py --self-test also rejects 6 corrupted variants of the committed records: binary digest, FDE bound,
overlap, two non-relocation bit flips and a shifted relocation offset.

Reproduce
---------
    python3 rebuild.py --verify-only --self-test          # committed bodies vs target, no compiler
    python3 rebuild.py --self-test --source-negatives     # live cargo build (needs the tikv-jemallocator 0.6.0 crates)
