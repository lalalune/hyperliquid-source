RE-007-node115-dex-registry-slot-apply
======================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: one complete FDE, newly registered, is reproduced relocation-qualified by a first-party function compiled
with rustc 1.95.0 (cargo release, opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as
global allocator):

| FDE | bytes | raw-equal / relocation B |
| --- | --- | --- |
| 0x38b4700..0x38b4a38 | 824 | 725 / 108 |

Every non-relocation byte is equal (rebuild.py, offline.log). No other of the 58 FDEs of 824 B has more than 400
equal bytes with it (twin_scan.py). It sits next to 0x38b4a40 (RE-007-node115-dex-registry-slot-set) and uses the
same clearinghouse lookups, the same perp dex / clearinghouse drop glue and the same 0x710-byte box.

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: sret (Result<_, E>, Ok tag 0x1a2), a 24-byte slot by pointer (rsi), an owned argument by pointer (rdx).
- The slot tag is a qword compared with 1 and kept for the error path. Tag 1: index at +8, registry at +0x10, then
  the clearinghouse and perp dex bounds checks with Err 0x156 unwraps (drops through 0x44e0810 and 0x42320d0, the
  two copies of the error drop glue also seen in 0x38b4a40). Tag 0: box at +8, clearinghouse at box +0x200.
- GOT 0x469be20 is called with the argument pointer itself (no copy) and the u64 at clearinghouse +0x58. Its
  result has the tag at +0 and a 0x40-byte Ok payload at +8, which is copied to a stack slot and passed by
  pointer with the clearinghouse to GOT 0x3c42880 (Result<(), E>).
- On Ok the 24-byte slot is copied into the result. On either error the error is copied out and, for tag 0, the
  box is dropped in line (0x38f9d40, 0x38fb820, sdallocx(box, 0x710, 0)).
- Landing pads drop the owned argument (0x38fca60: a String-like buffer at +0 and a buffer of 16-byte elements at
  +0x18) and the slot through an out-of-line slot drop (0x38fbea0) called with the tag and the payload pointer.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- Slot is an enum { New { box, registry ref }, Existing { index, registry ref } }. With New(box) alone
  (cfg neg_niche_slot) rustc picks a 16-byte niche layout (null registry reference) and the body is 765 B.
- The first GOT callee moves its by-value argument out without mutating it in place, so rustc deduces the
  parameter read-only and passes the caller pointer through. A callee that drops it in place
  (cfg neg_consuming_prepare) keeps a caller-side copy (870 B).
- As in RE-007-node115-dex-registry-slot-set, the perp dex and clearinghouse drop glue need other users in the
  codegen unit; without them (cfg neg_single_drop_user) the glue is inlined and the body is 739 B.
- What the two GOT callees do, the payload type and all names are unknown; support/src/lib.rs holds stand-ins.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives   (live rustc 1.95.0 build + controls)
    python3 rebuild.py --verify-only --self-test                 (committed artifacts only)
    python3 - < twin_scan.py
    python3 -m pytest -q tests/test_dex_registry_slot_apply_115.py

Licence: MIT (new code). No node binary was executed.
