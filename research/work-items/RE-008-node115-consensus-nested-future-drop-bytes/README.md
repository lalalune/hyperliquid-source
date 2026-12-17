RE-008 node 115 consensus: nested async fn future drop glues 0x5a48650, 0x5a44740, 0x5a486d0, 0x5a44a60 and Box drops 0x5b133d0, 0x2aa29c0, 0x2c8e900 (relocation-qualified, 542 B)
================================================================================================================================================================

Lane: consensus approach B (issue 3926). Seven complete .text FDEs, newly registered in
research/byte-windows.json: 0x5a48650..0x5a486c3 (node115-fp-re008-nested-future-drop-5a48650,
first commit of this packet) and 0x5a44740..0x5a447a1 (node115-fp-re008-nested-future-drop-5a44740,
added in a follow-up commit) and 0x5a486d0..0x5a48720 (node115-fp-re008-nested-future-drop-5a486d0,
second follow-up) and 0x5a44a60..0x5a44aa0 (node115-fp-re008-nested-future-drop-5a44a60, third
follow-up), and 0x5b133d0..0x5b1340e (node115-fp-re008-nested-future-drop-5b133d0, fourth follow-up),
and the twins 0x2aa29c0..0x2aa29fe and 0x2c8e900..0x2c8e93e (node115-fp-re008-nested-future-drop-2aa29c0
and -2c8e900, fifth follow-up). No registered window (inline or in any research/byte-windows/*.json
shard) overlapped either extent before registration (overlaps.py output in offline.log is empty).

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tokio 1.53.1,
tikv-jemallocator 0.6.0, upstream path crate up/ shared with
RE-008-node115-consensus-future-field-drop-bytes) rebuilds the drop glue of the future of

    async fn x<T>(p: (&u64, u64), t: T)            awaits y(..., t, ...)
    async fn y<T>(a, a2, a3: u64, t: T, k, q: u64, b: bool)
        builds OuterG { f: t, inner: Inner }, holds it across one yield_now().await

with T = the async move block future of fut() (the type whose drop glue 0x5a411d0 matched in
the earlier packet), and the drop glue of the future of

    async fn x2<T>(p: (&u64, u64), t: T)           awaits y2(t, ...) (no saved copy of p)
    async fn y2<T>(t: T, k1..k5: u64, c: bool)
        builds OuterG { f: t, inner: Inner }, then a 40-byte local z, holds both across a yield

with T = F, a 0x4d8-byte stand-in whose fields are wrapped in UnsafeCell so that F has no niche
(the target's x2 future keeps the 16-byte capture at +0 and F at +0x10; with a niche-bearing F
rustc moves F to offset 0). Third, the drop glue of the future of async fn y3<T>(four u64, T, two u64, bool) with y's body
and T = the fut() block future, dropped on its own (it is not an awaitee here). Fourth, the drop
glue of the future of async fn y4<F>(F, five u64, bool): y2's body, but it awaits a 1-byte
std::future::ready(()) and does not hold the bool across the await; dropped on its own. Fifth,
drop_in_place<Box<Bg>> where Bg is a 0x2a00-byte stand-in whose drop stays out of line; in the
target the boxed value is a future (its drop 0x5b0aa00 tests state bytes +0x29f8 and +0x29c8).
Sixth and seventh, the same Box drop shape for two distinct 0x1158-byte stand-ins Bg2 and Bg3 (two
types so that rustc's function merging does not fold the two rebuilt drops into one symbol).
Comparison of each whole symbol with its target FDE:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a48650 | 0x5a48650..0x5a486c3 | 115 | 99/99 | 16 (4 PLT32) |
| 0x5a44740 | 0x5a44740..0x5a447a1 | 97 | 81/81 | 16 (4 PLT32) |
| 0x5a486d0 | 0x5a486d0..0x5a48720 | 80 | 68/68 | 12 (3 PLT32) |
| 0x5a44a60 | 0x5a44a60..0x5a44aa0 | 64 | 52/52 | 12 (3 PLT32) |
| 0x5b133d0 | 0x5b133d0..0x5b1340e | 62 | 46/46 | 16 (2 PLT32, 2 GOTPCREL) |
| 0x2aa29c0 | 0x2aa29c0..0x2aa29fe | 62 | 46/46 | 16 (2 PLT32, 2 GOTPCREL) |
| 0x2c8e900 | 0x2c8e900..0x2c8e93e | 62 | 46/46 | 16 (2 PLT32, 2 GOTPCREL) |

Relocation fields: two tail jmps to the inner big() future drop (target 0x5a3a2c0), one call to
the OuterG<T> drop (target 0x5a411d0; in the rebuild LLVM folds it into the identical Outer2<T>
drop symbol) and _Unwind_Resume (0x63f0a50). For 0x5a44740: two tail jmps to the F drop
(0x5a5b3b0), one call to the Outer drop (0x5a41a80, matched in
RE-008-node115-consensus-nested-arc-enum-drop-bytes) and _Unwind_Resume. For 0x5a486d0: a call to the
Outer2 drop (0x5a411d0), a tail jmp to the inner future drop (0x5a3a2c0) and _Unwind_Resume.
For 0x5a44a60: a call to the Outer drop (0x5a41a80), a tail jmp to the F drop (0x5a5b3b0) and _Unwind_Resume. All four FDEs
have an LSDA; the LSDA bytes are not compared.

Controls: for 0x5a48650, codegen-units=4 and 16 each emit several copies of the x drop symbol
with different sizes (listed in offline.log), so rebuild.py records them as not present. For
0x5a44740, codegen-units=4 likewise has no single copy, and codegen-units=16 also reproduces the
97 bytes relocation-qualified. The controls therefore do not discriminate; the evidence is the
codegen-units=1 candidate. For 0x5a486d0 neither control has a single copy (present False). For 0x5a44a60 both
codegen-units=4 and 16 also reproduce the 64 bytes relocation-qualified, and the same holds for
0x5b133d0, 0x2aa29c0 and 0x2c8e900 (62 bytes each).

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* Outer state byte +0x2968: 0 -> if byte +0xd90 is 3, tail-jump 0x5a3a2c0 with base+0x68;
  3 -> inner state byte +0x2962: 0 -> if +0x1b50 is 3, tail-jump 0x5a3a2c0 with base+0xe28;
  3 -> call 0x5a411d0 with base+0x1b68 and clear byte +0x2961 (also on the unwind path).
* One direct caller, 0x59f9858, in FDE 0x59f73d0, which references consensus/network.rs (206,
  207, 215) and consensus/rpc.rs (244, 263) (RE-008-node115-consensus-closure records.json).
* 0x5a44740: state byte +0xf70: 0 -> tail-jump 0x5a5b3b0 with base+0x10; 3 -> inner state
  +0xf6a: 0 -> tail-jump 0x5a5b3b0 with base+0x4f8; 3 -> call 0x5a41a80 with base+0x9f8 and
  clear +0xf69. One direct caller, 0x5a79013, in FDE 0x5a77350, which references
  consensus/server.rs (653, 690).
* 0x5a486d0: state byte +0x1bc2: 0 -> if +0xdb0 is 3, tail-jump 0x5a3a2c0 with base+0x88;
  3 -> call 0x5a411d0 with base+0xdc8 and clear +0x1bc1. One direct caller, 0x59f9840, in FDE
  0x59f73d0 (network.rs/rpc.rs as above).
* 0x5a44a60: state byte +0xa72: 0 -> tail-jump 0x5a5b3b0 with base+0; 3 -> call 0x5a41a80 with
  base+0x500 and clear +0xa71. One direct caller, 0x5a78ffe, in FDE 0x5a77350 (server.rs 653, 690).
* 0x5b133d0: call 0x5b0aa00 with the box pointer, then free it with size 0x2a00 and flags 0.
  Eight direct callers in six FDEs; FDE 0x5a79730 references consensus/rpc.rs (197, 218, 230) and
  consensus/server.rs (481); the other five FDEs have no consensus Location references.
* 0x2aa29c0 / 0x2c8e900: call 0x2a973a0 / 0x2c85400, then free with size 0x1158. One direct caller
  each, 0x2af3ce7 in FDE 0x2af0660 and 0x2cbf46f in FDE 0x2cbbbe0; both FDEs reference
  consensus/server.rs (46, 50, 83, 90, 207, 217).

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
* For 0x5a44a60 the 1-byte awaitee at +0xa70 is inferred from the layout only; any 1-byte
  no-drop future fits.
* The real type behind F (0x4d8 bytes, drop 0x5a5b3b0) and why it has no niche in the outer
  future; the UnsafeCell wrapping is only a way to reproduce that property.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py
    python3 -m pytest -q tests/test_node115_consensus_nested_future_drop_bytes.py
