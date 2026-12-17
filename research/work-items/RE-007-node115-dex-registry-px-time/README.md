RE-007-node115-dex-registry-px-time
===================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: one complete FDE, 0x29debe0..0x29deddd (509 B), newly registered, is reproduced
relocation-qualified by a function compiled with rustc 1.95.0 (cargo release, opt-level 3,
overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as global allocator).
Raw-equal 465 B, relocation fields 44 B; every non-relocation byte is equal (rebuild.py, offline.log).
No other of the 75 FDEs of 509 B has more than 380 equal bytes with it (twin scan in offline.log).

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: sret (rdi), a pointer to a pointer to a pair (rsi; the pair holds a 20-byte address pointer and a state
  pointer), a 20-byte address pointer (rdx) and a context pointer (rcx).
- The 20 address bytes are copied from the pair's address pointer (r13) into a stack slot before the clearinghouse
  check, and copied again from r13 after the first call. The two pair pointers are loaded once.
- Clearinghouse 0 comes from the Vec at state +0x1330 (len +0x1340, ptr +0x1338). An empty Vec panics with error 0x156
  (unwrap_failed, location 0x648b990 = clearinghouses.rs:11:29 as in the time-gate and request-forward packets);
  on success the 0x156 temporary is dropped through 0x44e0810.
- GOT call 1 takes (context, address copy, &(clearinghouse, state +0x80, state +0x670)) and returns a u64.
  0 gives None (tag 0). Otherwise the value is converted as a signed integer and divided by the .rodata f64 at
  0x4599a0 (1000000.0).
- GOT call 2 takes (sret, context, address copy) and returns a 12-byte time. Its inline use is chrono's
  timestamp_millis (days from CE, *86400, *1000, nanos/1e6), clamped with test/cmovg to max(ms, 0).
- Output: tag 1 @0, f64 @8, u64 @0x10, the second argument's 20 bytes @0x18.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The two separate address copies need a reference that MIR GVN will not merge. GVN (rustc 1.95
  compiler/rustc_mir_transform/src/gvn.rs) unifies all derefs of a shared reference to a Freeze type. The rebuild
  therefore binds the address as a mutable reborrow (pair type (&mut [u8; 20], &St2), receiver &mut &mut pair). With a
  shared reference (cfg neg_shared_addr) the copies merge into one local and the body is 506 B. The real code may block
  GVN another way (for example a non-Freeze address type or a mutable capture); the receiver type is not proven.
- The time value is wrapped with DateTime::<Utc>::from_naive_utc_and_offset(time, Utc).timestamp_millis(). Writing
  t.and_utc().timestamp_millis() (cfg neg_naive_and_utc) leaves the time result slot without lifetime markers, so it
  cannot share the address slot, and the frame grows to 0xb8 (515 B).
- The GOT callees are stand-ins in a support crate (query, time). They take the address by value and black_box it
  mutably, so the caller cannot reuse its copy.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives   # live rustc 1.95.0 build + controls
    python3 rebuild.py --verify-only --self-test                 # committed artifacts only
    python3 -m pytest -q tests/test_dex_registry_px_time_115.py

Licence: MIT (new code). No node binary was executed.
