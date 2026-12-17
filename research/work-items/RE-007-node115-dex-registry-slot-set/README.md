RE-007-node115-dex-registry-slot-set
====================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: one complete FDE, newly registered, is reproduced relocation-qualified by a first-party function compiled
with rustc 1.95.0 (cargo release, opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as
global allocator):

| FDE | bytes | raw-equal / relocation B |
| --- | --- | --- |
| 0x38b4a40..0x38b4be5 | 421 | 340 / 88 |

Every non-relocation byte is equal (rebuild.py, offline.log). No other of the 184 FDEs of 421 B has more than 250
equal bytes with it (twin_scan.py).

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: sret (Result<_, E>, Ok tag 0x1a2), a 24-byte slot passed by pointer (rsi), a u64 (rdx).
- Slot tag is a DWORD compare with 1. Tag 1: index at +8, registry pointer at +0x10. The clearinghouse Vec
  (0x510-byte elements, reached through registry +8) and then the perp dex Vec (registry +0) are bounds-checked
  against the index; each failure panics with error 0x156 (unwrap_failed), each success drops the 0x156 temporary.
  The two drops go through 0x44e0810 and 0x42320d0, two 842-byte copies of the same error drop glue (790 raw-equal
  bytes); the rebuild calls one local copy for both (call operands are relocations).
- Other tag: box pointer at +8; the clearinghouse is at box +0x200, so the box is 0x200 + 0x510 = 0x710 bytes.
- Both paths compare the i64 at clearinghouse +0x378 with i64::MIN (xor eax, eax; cmp rax, [..]; jno). On MIN
  the result is Err 0x156; for a boxed slot the box is then dropped in line: 0x38f9d40 (269 B) on the perp dex,
  0x38fb820 (965 B) on the clearinghouse, sdallocx(box, 0x710, 0), with cleanup pads (clearinghouse drop and free
  when the first drop unwinds, free when the second does).
- Otherwise the u64 argument is stored at clearinghouse +0x448, the byte at +0x469 is set to 1 and the 24-byte
  slot is copied into the Ok result.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- Slot is an enum { New(Box<(perp dex 0x200 B, clearinghouse 0x510 B)>), Existing { index, registry ref, u32 } }
  passed and returned by value. The perp dex lookup result is not used.
- One MIN check after the match (LLVM threads it into each arm). A check written per arm (cfg neg_per_arm_check)
  gives 431 B; checked_neg().is_none() (cfg neg_checked_neg) carries an unlikely hint that keeps the slot drop out
  of line and gives 362 B.
- The perp dex and clearinghouse drop glue have other users in the same codegen unit, so they are called, not
  inlined; the rebuild adds one function dropping each by value. Without them (cfg neg_single_drop_user) the drop
  glue is inlined and the body is 739 B.
- Field contents of the stand-ins (strings, vectors, boxed trait objects) only make the drops non-trivial and able
  to unwind; field names and the real types are unknown.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives   (live rustc 1.95.0 build + controls)
    python3 rebuild.py --verify-only --self-test                 (committed artifacts only)
    python3 - < twin_scan.py
    python3 -m pytest -q tests/test_dex_registry_slot_set_115.py

Licence: MIT (new code). No node binary was executed.
