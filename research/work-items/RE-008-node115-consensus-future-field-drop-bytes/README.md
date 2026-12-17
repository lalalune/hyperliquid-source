RE-008 node 115 consensus: future field + nested Arc-enum struct drop glue 0x5a411d0 (relocation-qualified, 136 B)
===================================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a411d0..0x5a41258, newly
registered as `node115-fp-re008-future-field-drop-5a411d0` in research/byte-windows.json. No
registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tokio 1.53.1,
tikv-jemallocator 0.6.0, upstream path crate up/ owning the Arc payload types) rebuilds the drop
glue of Outer2 = { f: the future of an async move block that awaits a large inner future,
inner: Inner = { e: u8-tagged enum of two Arcs, g: G } } at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a411d0 | 0x5a411d0..0x5a41258 | 136 | 100/100 | 36 (4 GOTPCREL, 5 PLT32) |

Relocation fields: direct calls to the inner future drop (target 0x5a3a2c0), the G drop
(0x5a52490, also the tail jmp), the Inner drop on the unwind path (0x5a423a0) and _Unwind_Resume
(0x63f0a50); GOT calls to two Arc::drop_slow functions (slots 0x64dfdc8 and 0x64dfdb8) and two
panic_in_cleanup calls (slot 0x64df4c0). The Arc slots, the G drop and the Inner drop are the same
targets as in the 0x5a41a80 drop (RE-008-node115-consensus-nested-arc-enum-drop-bytes). The FDE
has an LSDA; the LSDA bytes are not compared.

Controls: codegen-units=4 and 16 give 124 B and do not match.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* If the byte at +0xdf0 is 3, the function calls 0x5a3a2c0 with base+0xc8; it then drops the
  u8-tagged Arc enum at +0/+8 and tail-jumps to 0x5a52490 with base+0x10.
* Four call sites in three FDEs; FDE 0x59f73d0 references consensus/network.rs (206, 207, 215)
  and consensus/rpc.rs (244, 263) (RE-008-node115-consensus-closure records.json).

Inferences
----------

* Field f is a coroutine at +0x70 whose only drop work is its awaitee at f+0x58 in suspend state 3,
  with its state byte at f+0xd80: the captures need no drop. The 11-word capture, the inner future
  body and its [u64; 388] padding are placeholders that reproduce these offsets.
* 0x5a3a2c0 is the drop of that awaited future (parked earlier in this lane; not compared here).

Unknowns
--------

* The real future and captured types and the network.rs/rpc.rs expressions that own the value.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-future-field-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-future-field-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-future-field-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_future_field_drop_bytes

--build runs cargo offline and locked (needs tokio 1.53.1 and tikv-jemallocator 0.6.0 in the
local registry); without it the committed rebuilt.hex is recompared against the target. No
captured binary is executed.
