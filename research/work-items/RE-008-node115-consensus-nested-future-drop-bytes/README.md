RE-008 node 115 consensus: nested async fn future drop glue 0x5a48650 (relocation-qualified, 115 B)
====================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a48650..0x5a486c3, newly
registered as node115-fp-re008-nested-future-drop-5a48650 in research/byte-windows.json. No
registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tokio 1.53.1,
tikv-jemallocator 0.6.0, upstream path crate up/ shared with
RE-008-node115-consensus-future-field-drop-bytes) rebuilds the drop glue of the future of

    async fn x<T>(p: (&u64, u64), t: T)            awaits y(..., t, ...)
    async fn y<T>(a, a2, a3: u64, t: T, k, q: u64, b: bool)
        builds OuterG { f: t, inner: Inner }, holds it across one yield_now().await

with T = the async move block future of fut() (the type whose drop glue 0x5a411d0 matched in
the earlier packet). Comparison of the whole symbol with the target FDE:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a48650 | 0x5a48650..0x5a486c3 | 115 | 99/99 | 16 (4 PLT32) |

Relocation fields: two tail jmps to the inner big() future drop (target 0x5a3a2c0), one call to
the OuterG<T> drop (target 0x5a411d0; in the rebuild LLVM folds it into the identical Outer2<T>
drop symbol) and _Unwind_Resume (0x63f0a50). The FDE has an LSDA; the LSDA bytes are not compared.

Controls: codegen-units=4 and 16 each emit several copies of this drop symbol with different
sizes (115, 244 and 97 B, listed in offline.log), so rebuild.py records them as not present and
they do not discriminate. The evidence is the codegen-units=1 candidate only.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* Outer state byte +0x2968: 0 -> if byte +0xd90 is 3, tail-jump 0x5a3a2c0 with base+0x68;
  3 -> inner state byte +0x2962: 0 -> if +0x1b50 is 3, tail-jump 0x5a3a2c0 with base+0xe28;
  3 -> call 0x5a411d0 with base+0x1b68 and clear byte +0x2961 (also on the unwind path).
* One direct caller, 0x59f9858, in FDE 0x59f73d0, which references consensus/network.rs (206,
  207, 215) and consensus/rpc.rs (244, 263) (RE-008-node115-consensus-closure records.json).

Inferences
----------

* The target is the drop of an async fn (or async block) future that captured a 16-byte
  value and a T at +0x10 and is suspended on a second async future; that second future
  captured T plus 0x28 bytes of no-drop values and a one-byte value, and holds a struct
  { T, Inner } with a drop flag across an await on a 16-byte no-drop future. The offsets fix the
  sizes, not the names: x, y, OuterG and the argument types are stand-ins.
* The 16-byte capture of the outer future needs a niche (here a reference). Without it rustc
  orders the 0x1bc0-byte inner future first (size-as-alignment sort) and the offsets differ.

Unknowns
--------

* Real names of x, y and their arguments, and what the await points are in the source.
* 0x5a44740 (97 B) has the same shape with T = F (drop 0x5a5b3b0) but this generic pair with
  the padded stand-in F sizes tried so far did not reproduce its inner offsets (work harness only,
  no packet evidence); it is not claimed.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py
    python3 -m pytest -q tests/test_node115_consensus_nested_future_drop_bytes.py
