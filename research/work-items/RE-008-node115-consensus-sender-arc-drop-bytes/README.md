RE-008 node 115 consensus: tokio UnboundedSender + Arc drop glue 0x5a56e20 (relocation-qualified, 222 B)
=========================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a56e20..0x5a56efe, newly
registered as `node115-fp-re008-sender-arc-drop-5a56e20` in research/byte-windows.json.
No registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=4, tokio 1.53.1,
tikv-jemallocator 0.6.0, upstream path crate up/ holding the message type, the Arc payload and the
channel constructor) rebuilds the drop glue at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a56e20 | 0x5a56e20..0x5a56efe | 222 | 194/194 | 28 (5 GOTPCREL, 2 PLT32) |

Relocation fields: the direct call to tokio list::Tx::close (target 0x581c500), two
Arc::drop_slow GOT calls on the normal path (channel, payload) and the same two in the cleanup
path, one _Unwind_Resume call (target 0x63f0a50) and one panic_in_cleanup GOT call (slot 0x64df4c0).
In the target the drop_slow slots 0x64e6f00 and 0x64e6eb0 have disk value 0 and one
R_X86_64_RELATIVE relocation each (0x5a8d900, 0x5a8c0f0). The FDE has an LSDA; the LSDA bytes are
not compared by this packet.

Controls (records.json, offline.log): codegen-units=2 gives 137 B, 8 and 16 give 238 B; none
match. Only codegen-units=4 places list::Tx::close in a different codegen unit from the drop glue
in this harness, which keeps close out of line while the Sender drop is inlined. That is a
property of this small harness partitioning, not a claim about the node codegen-unit count.
While developing the packet, a payload Y with a heap field (Vec) gave a second panic_in_cleanup pad
(228 B); the 8-byte AtomicU64 payload removes it. That intermediate build is not in the committed
controls.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* Field +0 is a pointer p; the code decrements [p+0x1c8], and on reaching zero calls 0x581c500
  with p+0x80, sets bit 2 in [p+0x110] with a cmpxchg loop, and if the old state was 0 takes the
  waker (vtable [p+0x100], data [p+0x108]) and calls vtable+8. It then decrements [p] and calls the
  drop_slow at slot 0x64e6f00 with the field address. Field +8 is a second Arc.
* 0x581c500 starts with lock xadd on [rdi+8], masks with ~0x1f, and compares with the block
  start index at [block+0x800]: a 32-slot tokio block with 0x800 bytes of values, so 64-byte
  messages.
* 0x5a8c0f0 (payload drop_slow) does only the weak decrement and frees 0x18 bytes, so the
  payload is 8 bytes with no drop glue. 0x5a8d900 (channel drop_slow) frees 0x820-byte blocks and
  calls 0x5a4c620 per message (last section of offline.log).
* 18 direct call sites in 8 FDEs. FDE 0x5a79730 references consensus/rpc.rs (197, 218, 230) and
  consensus/server.rs (481); FDE 0x5a7dce0 references consensus/server.rs (193, 200). The other
  six FDEs reference no consensus Location records (RE-008-node115-consensus-closure records.json).

Inferences
----------

* This is drop glue for a two-field value: a tokio::sync::mpsc::UnboundedSender of a 64-byte
  message (the tx_count, rx_waker and list offsets match tokio 1.53.1 Chan with the unbounded
  semaphore, as in the rebuild) and an Arc of an 8-byte value with no drop glue.
* 0x5a4c620 is then the drop glue of the 64-byte message type; its body is not analysed here.

Unknowns
--------

* Bounded vs unbounded is inferred from layout offsets only; a bounded Sender is not tested.
* Real names of the message enum and the 8-byte payload, and which expressions own the value.
* The node real codegen-unit placement of list::Tx::close.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_sender_arc_drop_bytes

--build runs cargo offline and locked (needs tokio 1.53.1 and tikv-jemallocator 0.6.0 in the
local registry); without it the committed rebuilt.hex is recompared against the target. No
captured binary is executed.
