RE-007-node115-dex-registry-pdi-sweep
=====================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: two complete FDEs of 684 B, newly registered, are reproduced relocation-qualified by the two
monomorphs of one generic function compiled with rustc 1.95.0 (cargo release, opt-level 3, overflow checks,
16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as global allocator):

| FDE | state layout | raw-equal / relocation B |
| --- | --- | --- |
| 0x2bf9660..0x2bf990c | St: clearinghouses at +0x7c0, records at +0x3ac0 | 614 / 72 |
| 0x54dca80..0x54dcd2c | St2: clearinghouses at +0x1330, records at +0x4630 | 627 / 72 |

Every non-relocation byte is equal (rebuild.py, offline.log). Total 1,368 B, raw-equal 1,241 B.

Not registered: 0x54dcd30..0x54dcfdc (684 B) is a second copy with the St layout. The same St build is
relocation-qualified against it (627 B raw-equal, offline.log, --unregistered-copy), and its .rodata
references are the same, but its direct callees are other copies (0x591ad20 / 0x593a7a0 / 0x56238f0 instead
of 0x23fd480 / 0x2419810 / 0x2c86c40). 0x593a7a0 reads the same state offsets as 0x2419810; the fill copy
0x591ad20 (1,311 B vs 1,745 B) is not tied to 0x23fd480 by anything here. It stays out until that is shown.
No other of the 32 FDEs of 684 B has more than 500 equal bytes with 0x2bf9660 (twin scan in offline.log).

Observations (target disassembly, offline.log)
----------------------------------------------
- One argument, the state pointer (rdi); no return value.
- The u64 at +0x50 of every 0x510-byte clearinghouse (Vec at state +0x7c0 / +0x1330) is collected into a new
  Vec<u64> (allocation n*8 through the GOT, 4x unrolled copy loop; empty Vec returns at once). The buffer is freed
  at the end with the jemalloc sized free (flags 0).
- For each collected value: bounds check against the Vec at state +0x3ac0 (+0x4630 in St2) of 0x200-byte records;
  out of range panics with error 0x156 (unwrap_failed); on success the 0x156 temporary is dropped through 0x42320d0.
  The record Vec pointer and length are re-read from the state on every iteration.
- For each 0x120-byte item of the record's Vec at +0: the u64 at +0x110 is loaded before the first call; an empty
  Vec (cap 0, ptr 8, len 0) is passed by reference to a direct callee (item, state, &vec); then the Vec is moved
  and passed by reference to a second direct callee together with the loaded value / 10000 (magic multiply) and the
  state. The second callee is also called by the 0x2c31910 family.
- Landing pads: drop of the error temporary, drop of the per-item Vec (0x2c86c40), each followed by the free of the
  collected buffer and _Unwind_Resume, and a terminate call for a panicking cleanup.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The state type is not Freeze (the rebuild puts a Cell<u64> in it). With a plain state (cfg neg_freeze_state)
  the record Vec loads are hoisted out of the loop and the body is 700 B.
- Both direct callees can unwind. With callees that cannot (cfg neg_nounwind_callees) the +0x110 load folds into
  the multiply ahead of the first call and the pads change (636 B).
- The per-item Vec element (0x2b8 B) has a drop that can unwind; the rebuild uses an enum with a boxed trait object.
  Without it (cfg neg_plain_ev) the terminate block and the second free/resume path go away (657 B).
- Field names, the element type and what the callees do are unknown. The callees are stand-ins that only keep
  their signatures.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives --unregistered-copy   # live rustc 1.95.0 build + controls
    python3 rebuild.py --verify-only --self-test                                     # committed artifacts only
    python3 -m pytest -q tests/test_dex_registry_pdi_sweep_115.py

Licence: MIT (new code). No node binary was executed.
