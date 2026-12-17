RE-007-node115-dex-registry-request-forward
===========================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: three complete FDEs (3 x 602 B = 1,806 B), newly registered, are reproduced
relocation-qualified by one generic function compiled with rustc 1.95.0 (cargo release,
opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as global allocator):

| FDE | Bytes | Instance | Raw-equal / reloc bytes |
| --- | ---: | --- | --- |
| 0x2c54de0..0x2c5503a | 602 | state with clearinghouses at +0x7c0 | 554 / 52 |
| 0x55c7640..0x55c789a | 602 | state with clearinghouses at +0x1330 | 560 / 52 |
| 0x55c78a0..0x55c7afa | 602 | state at +0x7c0, second CGU copy (same compiled body as 0x2c54de0) | 560 / 52 |

All non-relocation bytes are equal in all three windows (rebuild.py, offline.log).

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: sret, state, a 20-byte key pointer, a 32-byte moved value (String at +0, freed with
  sdallocx(ptr, cap, 0) on unwind), two u64 in r8/r9, one u64 and a pointer to a 24-byte optional on the stack.
- The optional's byte +0x10 == 2 means None. Some gives its first two words. None reads the 16-byte value at state +0x80:
  the tag is loaded as a full qword and compared with 1 (cmp rax,0x1). Error 0x10a is built before the test and
  dropped on both paths through the local drop glue 0x2c94f00 (0x5630000 in the St2 copy), so the result is the value or 0.
- A GOT call takes (&state+0x3f08 / +0x4a78, key). If it returns true the address slot is None; otherwise
  the key is compared with 20 zero bytes (pcmpeqb against a stack zero array, setne): Some(key) when non-zero.
- The state time at +0x60 (12 B) is copied before the clearinghouse lookup. Clearinghouse 0 comes from the Vec at
  +0x7c0 / +0x1330: an empty Vec panics with error 0x156 (unwrap_failed, location 0x648b990, the same constant the
  time-gate packet reads as clearinghouses.rs:11:29). On success the 0x156 temporary is dropped through 0x44e0810.
- A 0x71-byte record at rsp+0x40 holds: moved value @0, &clearinghouse @0x20, the pair @0x28, r9 @0x38, stack u64 @0x40,
  r8 @0x48, time @0x50, address tag @0x5c, address @0x5d. It goes by pointer, with &state+0x90 and the sret, to a
  second GOT callee whose result is returned unchanged.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The 16-byte optional at +0x80 is modelled as Option<[u64; 1]> read through
  ok_or(Missing).map(|a| a[0]).unwrap_or_else(|_| 0). A scalar Option<u64> compiles to 601 B, comparing a dword tag
  (neg_scalar_opt). So the real payload is probably an aggregate, not a bare u64. The real type is unknown.
- The address slot is one Option<[u8; 20]> field. That is what puts the tag at 0x5c, directly before the 20 bytes.
  The zero test is a slice comparison against a local zero array. Comparing the array by value with a zero
  constant compiles to 564 B (neg_const_zero).
- The set behind the first GOT call has interior mutability (modelled as a Cell). The state pointer then escapes,
  and the time copy stays before the later drop call. A plain set gives 578 B (neg_plain_set).
- The record's fields are declared as time, address option, pair, moved value, clearinghouse, r9, stack u64, r8.
  rustc reorders them into the observed layout, and the store order follows that declaration order.
- The clearinghouse lookup is a helper in a clearinghouses module, matching the panic location. The same lookup
  written inline gives the same bytes (alt_inline_lookup), so this packet does not prove the helper.
- The two GOT callees are stand-ins in a support crate (contains, submit). Only their signatures matter here.

Unknowns
--------
- What the function is called and what the two GOT callees do. The meaning of the state fields at +0x80, +0x90
  and +0x3f08, and of the 24-byte optional argument.

Negative and alternative source shapes (rebuild.py --source-negatives, offline.log)
-----------------------------------------------------------------------------------
| Shape (--cfg) | Compiled length | Result |
| --- | ---: | --- |
| neg_scalar_opt: optional at +0x80 as Option<u64> | 601 | DIFF (dword tag compare) |
| neg_plain_set: set without interior mutability | 578 | DIFF (time copy sinks below the lookup) |
| neg_const_zero: by-value compare with a zero array constant | 564 | DIFF |
| alt_inline_lookup: clearinghouse lookup written inline | 602 | qualifies (helper not distinguishable) |

rebuild.py --self-test also rejects 6 corrupted variants of the committed records: binary digest, FDE bound,
overlap, two non-relocation bit flips and a shifted relocation offset.

Reproduce
---------
    python3 rebuild.py --verify-only --self-test          # committed bodies vs target, no compiler
    python3 rebuild.py --self-test --source-negatives     # live cargo build (needs the tikv-jemallocator 0.6.0 crates)
