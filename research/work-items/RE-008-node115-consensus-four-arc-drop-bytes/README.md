RE-008 node 115 consensus: four-Arc drop glue 0x5a4e6a0 (relocation-qualified, 199 B)
=====================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a4e6a0..0x5a4e767, newly
registered as `node115-fp-re008-four-arc-drop-5a4e6a0` in research/byte-windows.json.
No registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, default codegen-units=16,
tikv-jemallocator 0.6.0, upstream path crate up/ holding the Arc payload types) rebuilds the drop
glue at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a4e6a0 | 0x5a4e6a0..0x5a4e767 | 199 | 159/159 | 40 (9 GOTPCREL, 1 PLT32) |

Relocation fields: four Arc::drop_slow GOT calls on the normal path, three more in the cleanup
chain, one _Unwind_Resume call and two core::panicking::panic_in_cleanup GOT calls. In the target
each GOT slot has disk value 0 and one R_X86_64_RELATIVE relocation; the four drop_slow slots point
to four distinct functions (0x5a8e800, 0x5a8e320, 0x5a8ca60, 0x5a8c110), the two terminate calls
share slot 0x64df4c0, and _Unwind_Resume is the direct call to 0x63f0a50. The FDE has an LSDA
(at 0x3e69f4 in the FDE record); the LSDA bytes are not compared by this packet.

Controls (records.json, offline.log):

* codegen-units=1: the rebuilt symbol is 118 B, not 199 B, so it does not match. The
  codegen-unit setting discriminates here; 16 matches.
* feature abc, nesting I = { a, b, c } and S = { i, d }: also 199 B and relocation-qualified, so the
  packet does not decide whether the nested struct holds the first two or the first three Arcs.
* feature flat, S = { a, b, c, d } without nesting: 193 B, does not match.
* -Zshare-generics=yes: also relocation-qualified; the GOT calls to drop_slow appear without it.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* The function takes one pointer and runs `lock dec` on the strong count of four consecutive
  pointer fields at +0, +8, +0x10, +0x18; on reaching zero it calls the slot for that field with
  the field address. The last field is a tail jump.
* The cleanup code has two separate panic_in_cleanup calls through the same GOT slot.
* Seven direct call sites in three FDEs: 0x5a4e800..0x5a4ea96 (2), 0x5a5c2e0..0x5a5c3e5 (3) and
  0x5a79730..0x5a7b155 (2). The last references Location records for node/src/consensus/rpc.rs
  (197, 218, 230) and consensus/server.rs (481) (RE-008-node115-consensus-closure records.json).
  The other two FDEs reference no consensus Location records.
* Two of the drop_slow targets (0x5a8e800, 0x5a8e320) free an ArcInner of 0x338 bytes and the
  0x5a8c110 target frees 0xc8 bytes (mov esi immediates, last section of offline.log).

Inferences
----------

* This is rustc drop glue for a struct of four Arc fields with distinct payload types. The two
  terminate blocks come from a nested struct whose own drop glue (with its own terminate block) LLVM
  inlined; the flat four-field control (feature flat) gives a 193 B symbol that does not match.
* Only the field layout and the out-of-line drop_slow calls are fixed by the bytes; the payload
  types A..D in up/ are placeholders, and their sizes do not affect this function.

Unknowns
--------

* The real type names and payloads. The 0x338-byte ArcInner size fits a tokio mpsc channel, but
  that is not checked here.
* Whether the nested struct holds two or three of the Arcs (both controls match).
* Which expressions at rpc.rs:197/218/230 or server.rs:481 own the value, and what the two
  callers without consensus Location records are.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-four-arc-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-four-arc-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-four-arc-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_four_arc_drop_bytes

--build runs cargo offline and locked (needs tikv-jemallocator 0.6.0 in the local registry, and
RUSTC_BOOTSTRAP for the share-generics control only); without it the committed rebuilt.hex is
recompared against the target. No captured binary is executed.
