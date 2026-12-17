RE-008 node 115 consensus: tokio UnboundedReceiver + Arc drop glue 0x5a555c0 (relocation-qualified, 84 B)
==========================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a555c0..0x5a55614, newly
registered as `node115-fp-re008-receiver-arc-drop-5a555c0` in research/byte-windows.json. No
registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tokio 1.53.1,
tikv-jemallocator 0.6.0, upstream path crate up/) rebuilds the drop glue of
R = { rx: UnboundedReceiver of a 64-byte M, y: Arc of an 8-byte Y } at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a555c0 | 0x5a555c0..0x5a55614 | 84 | 68/68 | 16 (2 GOTPCREL, 2 PLT32) |

Relocation fields: the direct call to the receiver drop glue (source
drop_in_place of tokio UnboundedReceiver, target 0x5a5cf00), the Arc::drop_slow GOT call on the
normal and cleanup paths (target slot 0x64e6eb0, R_X86_64_RELATIVE 0x5a8c0f0) and _Unwind_Resume
(0x63f0a50). The FDE has an LSDA; the LSDA bytes are not compared.

Controls: codegen-units=4 gives 131 B and 16 gives 137 B; neither matches.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* The function calls 0x5a5cf00 with the value address, then drops an Arc at +8 through slot
  0x64e6eb0; the cleanup path drops the same Arc and has no terminate pad.
* Slot 0x64e6eb0 is the same slot the Sender + Arc drop 0x5a56e20 uses for its Arc
  (RE-008-node115-consensus-sender-arc-drop-bytes), and its drop_slow 0x5a8c0f0 frees 0x18 bytes.
* 0x5a5cf00 begins by setting a flag byte at [chan+0x1b8], or-ing 1 into [chan+0x1c0] and taking
  a lock byte at [chan+0x188] (first lines of its disassembly; not compared here).
* Three call sites, in FDEs 0x5a7c7d0 (2) and 0x5a7dce0 (1); 0x5a7dce0 references
  consensus/server.rs (193, 200) (RE-008-node115-consensus-closure records.json).

Inferences
----------

* R is the receiving half paired with the same 8-byte Arc payload as the sending-half value at
  0x5a56e20: tokio 1.53.1 Rx drop sets rx_closed, closes the unbounded semaphore and notifies, which
  fits the 0x5a5cf00 prologue offsets.

Unknowns
--------

* Real names of the message and payload types and of the owning expressions in server.rs.
* 0x5a5cf00 itself is not compared.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-receiver-arc-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-receiver-arc-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-receiver-arc-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_receiver_arc_drop_bytes

--build runs cargo offline and locked (needs tokio 1.53.1 and tikv-jemallocator 0.6.0 in the
local registry); without it the committed rebuilt.hex is recompared against the target. No
captured binary is executed.
