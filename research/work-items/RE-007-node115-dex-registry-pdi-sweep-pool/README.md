RE-007-node115-dex-registry-pdi-sweep-pool
==========================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: two complete FDEs of 644 B, newly registered, are reproduced relocation-qualified by the two
monomorphs of one generic function compiled with rustc 1.95.0 (cargo release, opt-level 3, overflow checks,
16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as global allocator):

| FDE | state layout | raw-equal / relocation B |
| --- | --- | --- |
| 0x2bf8ae0..0x2bf8d64 | St: clearinghouses +0x7c0, records +0x3ac0, pool field +0x3ce8 | 573 / 76 |
| 0x54db710..0x54db994 | St2: clearinghouses +0x1330, records +0x4630, pool field +0x4858 | 585 / 76 |

Every non-relocation byte is equal (rebuild.py, offline.log). Total 1,288 B, raw-equal 1,158 B.
Sibling of RE-007-node115-dex-registry-pdi-sweep (same collect loop, record lookup and second callee 0x2419810).

Not registered: 0x54db480..0x54db704 (644 B) is a second copy with the St layout. The same St build is
relocation-qualified against it (584 B raw-equal, offline.log, --unregistered-copy) and its .rodata references are
the same, but its direct callees are other copies (0x5a10db0 / 0x593a7a0 / 0x5a11390 / 0x593cad0, 750 / 2883 / 750 /
3206 B) instead of 0x2d2ec90 / 0x2419810 / 0x2d2e980 / 0x241a3c0 (782 / 2992 / 782 / 3287 B). It stays out until their
identity is shown. No other of the 76 FDEs of 644 B has more than 500 equal bytes with 0x2bf8ae0 (twin scan).

Observations (target disassembly, offline.log)
----------------------------------------------
- One argument, the state pointer (rdi); no return value.
- The u64 at +0x50 of every 0x510-byte clearinghouse is collected into a new Vec<u64> (allocation n*8 through the GOT,
  4x unrolled copy loop). An empty clearinghouse Vec skips straight to the last step. The buffer is freed after the loop
  with the jemalloc sized free (flags 0).
- For each collected value: bounds check against the 0x200-byte record Vec at state +0x3ac0 (+0x4630); out of range
  panics with error 0x156 (unwrap_failed); on success the 0x156 temporary is dropped through 0x42320d0. The record Vec
  pointer and length are re-read on every iteration. An empty Vec (cap 0, ptr 8, len 0) and the record's field at +0x188
  go to a direct callee (field, state, &vec); the Vec is then moved and passed by reference with the value and the state
  to a second direct callee (0x2419810, the same as in the pdi-sweep packet).
- Last step: another empty Vec is filled from the state field at +0x3ce8 (+0x4858) by a third direct callee and passed
  with the state to a fourth.
- Landing pads drop the error temporary and either Vec (two different drop functions), free the collected buffer and
  resume; two terminate calls cover cleanups that can unwind.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The state type is not Freeze (a Cell<u64> in the rebuild). With a plain state (cfg neg_freeze_state) the record Vec
  loads are hoisted and the body is 671 B.
- All four direct callees can unwind; with callees that cannot (cfg neg_nounwind_callees) the body is 608 B.
- Both Vec element types have drops that can unwind (enums with a boxed trait object in the rebuild). Without them
  (cfg neg_plain_ev) the body keeps 644 B but its bytes differ (not relocation-qualified).
- Field names, element types and what the callees do are unknown; the callees are stand-ins that keep only signatures.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives --unregistered-copy   # live rustc 1.95.0 build + controls
    python3 rebuild.py --verify-only --self-test                                     # committed artifacts only
    python3 -m pytest -q tests/test_dex_registry_pdi_sweep_pool_115.py

Licence: MIT (new code). No node binary was executed.
