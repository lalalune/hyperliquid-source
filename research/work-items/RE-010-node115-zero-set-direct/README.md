RE-010 #3924: zero-set action handlers, direct-dispatcher twins 0x283c0b0 and 0x283c800 (2 x 129 B, relocation-qualified)

Result: both complete #115 FDEs (0x283c0b0..0x283c131 and 0x283c800..0x283c881) equal the
rustc 1.95.0 object body of zero_set_handler in main.rs outside four declared relocation
fields. Each copy has 113 raw-equal bytes and 16 relocation bytes (offline.log, records.json).
The relocation destinations are decoded from the target and checked for kind, never written
into the committed body (rebuilt-a.hex is the unplaced object body).

Observations (from the node bytes, see offline.log):
- The two FDEs have equal instructions; only rip-relative displacements differ. Every
  relocation field reaches the same destination in both copies: direct calls to 0x26d59a0
  (registered dependency window VacantEntry::insert_entry), 0x24722c0 (registered dependency
  window, B-tree map drop) and 0x63f0a50 (_Unwind_Resume), and a GOT call through slot
  0x64df4c0 (RELATIVE 0x1680cab, the cleanup panic).
- Callers: 0x283c0b0 from 0x2bdba51; 0x283c800 from 0x2bdba1e and 0x2bdba67. All three calls
  sit in the 374 B function at 0x2bdb920, just before the direct router 0x2bdbaa0.
- Stored result: u16 0x1a2 at +0, u64 1 at +8 and the one-element map at +0x10..+0x28. This is
  the same layout as the timed-router copies 0x532eb50 / 0x532fb80
  (RE-010-node115-zero-set-handlers).

Inferences:
- These are the direct-router copies of the same handler source as the timed copies. The
  handler code in main.rs is the same as in RE-010-node115-zero-set-handlers. The only
  difference is that this crate also defines the jemalloc global allocator shim (copied from
  RE-010-node115-venue-name-handlers). With the shim, BTreeMap::insert on the empty map is inlined
  down to a call of VacantEntry::insert_entry (this shape). Without it, insert stays a call
  (the 105 B shape of the timed copies). In the node both shapes come from one binary. Which
  crate or CGU context makes the difference there is not known. The allocator shim is a
  modelling device that reproduces each shape, not a claim about the node's crate layout.
- Names, the payload type and attribution are as in RE-010-node115-zero-set-handlers. The
  callees stay with their dependency windows and are not credited here.

Negative control: the same main.rs without the global allocator gives the 105 B body
(insert called), which is not relocation-qualified against these copies (verify.py --negative).

Unknowns: the action variants these arms serve, the meaning of the set, and the dispatcher
0x2bdb920 itself (not compared here).

Reproduce: python3 research/work-items/RE-010-node115-zero-set-direct/verify.py (needs rustc
+1.95.0 with the x86_64-unknown-linux-gnu target, capstone and the #115 node artifact).
--write regenerates records.json and rebuilt-a.hex. Test:
tests/test_action_dispatch_zero_set_direct_115.py.
