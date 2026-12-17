RE-008 node #115 consensus: drop_in_place<Result<String, anyhow::Error>> 0x5a59ce0 (relocation-qualified, 36 B)
================================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a59ce0..0x5a59d04, newly
registered as `node115-fp-re008-anyhow-result-string-drop-5a59ce0` in research/byte-windows.json.
No registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration. No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0, lto=thin, overflow-checks, codegen-units=1, tikv-jemallocator 0.6.0,
anyhow 1.0.105) rebuilds the drop glue at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a59ce0 | 0x5a59ce0..0x5a59d04 | 36 | 32/32 | 4 (GOTPCREL +32) |

The GOTPCREL field (tail jmp through the GOT) relocates to `_rjem_sdallocx` in the rebuild. In the
target it reads GOT slot 0x64df4a0, on-disk value 0, single dynamic relocation R_X86_64_RELATIVE
addend 0x635de30 (the same slot as the other RE-008 consensus drop packets). The codegen-units=16
control gives the same relocation-qualified bytes, so this unit does not discriminate the
codegen-unit setting. Numbers: offline.log, records.json.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* One .eh_frame FDE, no LSDA, one direct caller: call at 0x59f940c inside FDE 0x59f73d0..0x59f988b,
  in a landing-pad path. That FDE references Location records for node/src/consensus/network.rs
  (206, 207, 215) and consensus/rpc.rs (244, 263) (RE-008-node115-consensus-closure records.json).
* The function takes two scalars (rdi, rsi), not a pointer. rdi == i64::MIN (neg overflows, jo)
  tail-calls the first word of the vtable stored at [rsi] with rsi as argument; rdi == 0 returns;
  otherwise it tail-calls sdallocx(rsi, rdi, 0).

Inferences
----------

* This is rustc drop glue for a Result<String, anyhow::Error>-shaped value whose Err niche is
  capacity == i64::MIN. anyhow::Error is a thin pointer to an ErrorImpl whose first field is the
  vtable, and vtable slot 0 is object_drop. LLVM argument promotion turned the pointer argument into
  the (capacity, pointer) scalar pair, since only those two words are read. The rebuild symbol is
  core::ptr::drop_in_place<core::result::Result<alloc::string::String, anyhow::Error>>.

Unknowns
--------

* String vs Vec<u8> for the Ok payload: not probed; the drop glue does not read the length.
* Whether the Err type is anyhow::Error or another thin-pointer error with the same vtable layout
  (for example eyre::Report). anyhow is preferred only because anyhow 1.0.105 is already placed
  in node #115 by RE-005-node115-error-drop-glue.
* Which expression in network.rs/rpc.rs owns the value, and the real names in the caller.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-anyhow-result-string-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-anyhow-result-string-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_anyhow_result_string_drop_bytes

--build runs cargo (offline, locked; needs anyhow 1.0.105 and tikv-jemallocator 0.6.0 in the
cargo cache) twice under work/; without --build the committed rebuilt.hex is recompared against
the target. Nothing captured is executed.
