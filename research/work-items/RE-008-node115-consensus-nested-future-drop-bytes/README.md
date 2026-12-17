RE-008 node 115 consensus: nested async fn future drop glues 0x5a48650, 0x5a44740, 0x5a486d0, 0x5a44a60, Box drops 0x5b133d0, 0x2aa29c0, 0x2c8e900 and struct drops 0x2aa2190, 0x2c8e090, 0x2aaa060, 0x2c928c0, 0x2ab4880, 0x2c9a120 Box<enum> drop 0x2aad8a0, three-Arc struct drop 0x5a56f00 and struct drops 0x2df9c40, 0x2aba8d0, 0x2c9dc30, 0x2ac9270, 0x2a931a0, 0x2c820f0 (relocation-qualified, 2,329 B)
===============================================================================================================================================================================================================================================================================================================================================================================

Lane: consensus approach B (issue 3926). Twenty-one complete .text FDEs, newly registered in
research/byte-windows.json: 0x5a48650..0x5a486c3 (node115-fp-re008-nested-future-drop-5a48650,
first commit of this packet) and 0x5a44740..0x5a447a1 (node115-fp-re008-nested-future-drop-5a44740,
added in a follow-up commit) and 0x5a486d0..0x5a48720 (node115-fp-re008-nested-future-drop-5a486d0,
second follow-up) and 0x5a44a60..0x5a44aa0 (node115-fp-re008-nested-future-drop-5a44a60, third
follow-up), and 0x5b133d0..0x5b1340e (node115-fp-re008-nested-future-drop-5b133d0, fourth follow-up),
and the twins 0x2aa29c0..0x2aa29fe and 0x2c8e900..0x2c8e93e (node115-fp-re008-nested-future-drop-2aa29c0
and -2c8e900, fifth follow-up), and the twins 0x2aa2190..0x2aa21f4 and 0x2c8e090..0x2c8e0f4
(node115-fp-re008-nested-future-drop-2aa2190 and -2c8e090, sixth follow-up), and the twins
0x2aaa060..0x2aaa0dc and 0x2c928c0..0x2c9293c (-2aaa060 and -2c928c0, seventh follow-up), and the
twins 0x2ab4880..0x2ab4921 and 0x2c9a120..0x2c9a1c1 (-2ab4880 and -2c9a120, eighth follow-up), and
0x2aad8a0..0x2aad8e7 (-2aad8a0, ninth follow-up), and 0x5a56f00..0x5a56f94 (-5a56f00, tenth follow-up), and 0x2df9c40..0x2df9ce3 (-2df9c40, eleventh follow-up), and the twins 0x2aba8d0..0x2aba915 and
0x2c9dc30..0x2c9dc75 (-2aba8d0 and -2c9dc30, twelfth follow-up), and 0x2ac9270..0x2ac92cf (-2ac9270, thirteenth follow-up), and the twins 0x2a931a0..0x2a93269 and 0x2c820f0..0x2c821b9
(-2a931a0 and -2c820f0, fourteenth follow-up). No registered window (inline or in any research/byte-windows/*.json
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
Eighth and ninth, drop glue of Sx / Sx2 = { p: (&u64, u64, u64), a: Arc<W>, u: U, z: UnsafeCell<Zt> }
(Zt2 for Sx2), where U is a type in the upstream crate up/ with a Drop impl that may panic. The
reference in p gives the struct its largest niche at offset 0, which keeps p first and the Arc
second; W holds a Box<dyn Any> so Arc<W>::drop_slow may unwind, as in the target. Tenth and
eleventh, Sy / Sy2 = { p, m: HashMap<u64, [u64; 4], BuildHasherDefault<Hz>> (40-byte Copy entries,
zero-size hasher), u: U, z: UnsafeCell<Zt> (Zt2) }. Twelfth and thirteenth, Sv<Zt> / Sv<Zt5> =
{ f: UnsafeCell<Z>, s: String, w: Wv }, where Wv = { v: Vec<u8>, x: [u64; 3] } lives in the upstream
crate with a Drop impl that may panic (so its drop glue calls Wv::drop through the GOT, then frees v).
Fourteenth, drop_in_place<Box<Qe>> with Qe = enum { A(u32), B(UnsafeCell<Pl>), C(u32) } (0xe8 bytes):
the u32 first field of A sets a u32 tag, the third variant makes the test "tag == 1".
Fifteenth, T3 = { a: Arc<W>, b: Arc<W2>, c: Arc<W2> } with W and W2 upstream payloads holding a
Box<dyn Any>, so each Arc::drop_slow can unwind (two landing pads, panic_in_cleanup in the cleanup path).
Sixteenth, Sq = { o: Option<G>, s: String, w: Wv } (declaration order; rustc lays it out as s +0, w +0x18,
o +0x48, and drops o first).
Seventeenth and eighteenth, Sk / Sk2 = { k: Nz, a: Arc<W> / Arc<W2> } with Nz([u64; 4]) whose Drop does
ptr::write_volatile(&mut self.0, [0; 4]) and then self.0 = ONE ([1, 0, 0, 0]); the volatile store goes
through a zeroed stack temporary and ONE is copied from .rodata, as in the target. Both target copies jump
to the same drop_slow; the rebuild uses W and W2 only so that LLVM does not merge the two identical drops.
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
| 0x2aa2190 | 0x2aa2190..0x2aa21f4 | 100 | 72/72 | 28 (3 PLT32, 4 GOTPCREL) |
| 0x2c8e090 | 0x2c8e090..0x2c8e0f4 | 100 | 72/72 | 28 (3 PLT32, 4 GOTPCREL) |
| 0x2aaa060 | 0x2aaa060..0x2aaa0dc | 124 | 100/100 | 24 (3 PLT32, 3 GOTPCREL) |
| 0x2c928c0 | 0x2c928c0..0x2c9293c | 124 | 100/100 | 24 (3 PLT32, 3 GOTPCREL) |
| 0x2ab4880 | 0x2ab4880..0x2ab4921 | 161 | 121/121 | 40 (4 PLT32, 6 GOTPCREL) |
| 0x2c9a120 | 0x2c9a120..0x2c9a1c1 | 161 | 121/121 | 40 (4 PLT32, 6 GOTPCREL) |
| 0x2aad8a0 | 0x2aad8a0..0x2aad8e7 | 71 | 55/55 | 16 (2 PLT32, 2 GOTPCREL) |
| 0x5a56f00 | 0x5a56f00..0x5a56f94 | 148 | 120/120 | 28 (1 PLT32, 6 GOTPCREL) |
| 0x2df9c40 | 0x2df9c40..0x2df9ce3 | 163 | 127/127 | 36 (3 PLT32, 6 GOTPCREL) |
| 0x2aba8d0 | 0x2aba8d0..0x2aba915 | 69 | 57/57 | 12 (2 PC32 data, 1 GOTPCREL) |
| 0x2c9dc30 | 0x2c9dc30..0x2c9dc75 | 69 | 57/57 | 12 (2 PC32 data, 1 GOTPCREL) |
| 0x2ac9270 | 0x2ac9270..0x2ac92cf | 95 | 71/71 | 24 (3 PLT32, 3 GOTPCREL) |
| 0x2a931a0 | 0x2a931a0..0x2a93269 | 201 | 165/165 | 36 (6 PLT32, 3 GOTPCREL) |
| 0x2c820f0 | 0x2c820f0..0x2c821b9 | 201 | 165/165 | 36 (6 PLT32, 3 GOTPCREL) |

Relocation fields: two tail jmps to the inner big() future drop (target 0x5a3a2c0), one call to
the OuterG<T> drop (target 0x5a411d0; in the rebuild LLVM folds it into the identical Outer2<T>
drop symbol) and _Unwind_Resume (0x63f0a50). For 0x5a44740: two tail jmps to the F drop
(0x5a5b3b0), one call to the Outer drop (0x5a41a80, matched in
RE-008-node115-consensus-nested-arc-enum-drop-bytes) and _Unwind_Resume. For 0x5a486d0: a call to the
Outer2 drop (0x5a411d0), a tail jmp to the inner future drop (0x5a3a2c0) and _Unwind_Resume.
For 0x5a44a60: a call to the Outer drop (0x5a41a80), a tail jmp to the F drop (0x5a5b3b0) and _Unwind_Resume. All four FDEs
have an LSDA; the LSDA bytes are not compared.

Controls (records.json, offline.log): codegen-units=4 and 16 builds of the same source. "no single
copy" means the control emits several copies of the symbol with different sizes, which rebuild.py
records as not present.

| target | codegen-units=4 | codegen-units=16 |
|---|---|---|
| 0x5a48650 | reproduces (115 B) | no single copy |
| 0x5a44740 | reproduces | reproduces |
| 0x5a486d0 | reproduces (80 B) | no single copy |
| 0x5a44a60, 0x5b133d0, 0x2aa29c0, 0x2c8e900, 0x2aa2190, 0x2c8e090, 0x2aaa060, 0x2c928c0, 0x2ab4880, 0x2c9a120, 0x2aad8a0, 0x5a56f00, 0x2df9c40, 0x2aba8d0, 0x2c9dc30, 0x2ac9270, 0x2a931a0, 0x2c820f0 | reproduces | reproduces |

Drop glue of this kind does not depend on the codegen-unit count, so the controls do not
discriminate; the evidence is the codegen-units=1 candidate.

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
* 0x2aa2190 / 0x2c8e090: Arc at +0x18 (lock dec, drop_slow), then the +0x20 field's Drop impl, then
  tail-jump to the +0x48 field drop; the unwind paths drop the remaining fields. Two direct callers
  each; 0x2af3f1f (FDE 0x2af0660) and 0x2cbf5bc (FDE 0x2cbbbe0) are in FDEs referencing
  consensus/server.rs; the other caller of each is in an FDE without consensus Location references.
* 0x2aaa060 / 0x2c928c0: if the bucket mask at +0x20 is nonzero, free the table allocation
  (ctrl pointer at +0x18 minus the 40-byte-bucket area); then the +0x38 Drop impl and the +0x60
  drop. One direct caller each, 0x2af408e (FDE 0x2af0660) and 0x2cbf703 (FDE 0x2cbbbe0), both in
  FDEs referencing consensus/server.rs.
* 0x2ab4880 / 0x2c9a120: 54 / 46 direct callers in 32 / 28 FDEs; one caller FDE each (0x2af0660 /
  0x2cbbbe0) references consensus/server.rs, the others have no consensus Location references.
* 0x2aad8a0: if the u32 at +0 is 1, call 0x2a95c40 with +8; then free the box (size 0xe8). Seven
  direct callers; two (0x2af8b11, 0x2af8b22) are in FDE 0x2af77f0, which references
  consensus/state.rs (210, 232) and consensus/timer.rs (23); the other five FDEs have none.
* 0x5a56f00: three Arc fields at +0, +8, +0x10: lock dec each, drop_slow through GOT slot 0x64e6f08
  (RELATIVE 0x5a8e150) for +0 and slot 0x64e6f10 (RELATIVE 0x5a8e8a0) for +8 and +0x10, so the last two
  share one payload type. Landing pads after the first and second drop_slow drop the remaining Arcs, then
  _Unwind_Resume; a panic in cleanup calls panic_in_cleanup. Three direct callers: 0x2afad7d in FDE
  0x2afa140, which references consensus/server.rs (238, 242, 515), and 0x5a4e96a / 0x5a4ea66 in FDE
  0x5a4e800, which has no consensus Location references.
* 0x2df9c40: if the word at +0x48 is not i64::MIN (the Option niche in a capacity field), call
  0x2df6940 with +0x48; free the byte buffer at +0/+8 (size = capacity, flags 0); call the +0x18
  field Drop impl through GOT slot 0x64e10a0, then free its byte buffer at +0x18/+0x20. Unwind
  paths: after 0x2df6940, free +0 and call 0x2dfcf60 (the +0x18 field drop glue); after the Drop
  impl, free +0x18. 25 direct callers in 9 FDEs; two (0x2e1d6db, 0x2e1d6eb) are in FDE 0x2e1b6b0,
  which references consensus/state.rs (123); the other eight FDEs have no consensus Location references.
* 0x2aba8d0 / 0x2c9dc30: zero 32 bytes at +8 through a stack temporary (two 16-byte stores, high half
  first), then copy the 32 bytes at .rodata 0x457d20 (01 followed by 31 zero bytes) to +8, then lock dec the
  Arc at +0 and tail-jump through GOT slot 0x64e6f20 (RELATIVE 0x5a8ca60) when it reaches zero; both copies
  use the same slot and the same constant. rebuild.py records the 16 bytes each PC32 field reads in the rebuild
  and checks the target reads the same bytes. Five direct callers each, all in FDE 0x2af0660 / 0x2cbbbe0,
  which reference consensus/server.rs (46, 50, 83, 90, 207, 217).
* 0x2ac9270: if the capacity at +0 is non-zero, free the byte buffer at +8 through GOT slot 0x64df4a0
  (RELATIVE 0x635de30, sdallocx with flags 0), lock dec the Arc at +0x18 and call GOT slot 0x64e6f20
  (RELATIVE 0x5a8ca60) at zero, then tail-jump to the +0x20 field drop 0x2ac1fb0. Landing pad: drop +0x20
  through 0x2ac1fb0 and resume; a panic there calls GOT slot 0x64df4c0 (panic_in_cleanup). Five direct
  callers: two in FDE 0x2af8be0, which references consensus/server.rs (530, 547, 605, 613), three in FDE
  0x2aa96b0 (no consensus Location references). The rebuild Sw<Zt> = { s: String, a: Arc<W>, z: UnsafeCell<Zt> }
  is a stand-in: the offsets and drop order fix a { Vec<u8>/String, Arc, Z } shape, not the names.
* 0x2a931a0 / 0x2c820f0 (the Z field dropped by 0x2aa2190 / 0x2aaa060 and 0x2c8e090 / 0x2c928c0): drop X at
  +0x18 (0x2ab92a0 / 0x2c9cea0), Y at +0x280 (0x2a03490 in both), then the Box<dyn Trait> at +0 (data, vtable): call
  the vtable drop if non-null, then free through GOT slot 0x64df4a0 with jemalloc flags from the vtable size/align.
  Landing pads: after the vtable drop the Box dealloc is inlined; after X or Y the Box<dyn> drop is called out of
  line (0x2aa8a20 / 0x2c91ad0). The 8 bytes at +0x10 are not read. Rebuild: Zr<X, dyn Tr> = { x: UnsafeCell<X>,
  y: UnsafeCell<Ya>, b: (Box<dyn Tr>, u64) }. In #115, 0x2ab92a0/0x2c9cea0 and 0x2aa8a20/0x2c91ad0 are byte-identical
  pairs (one generic instantiated in two codegen units); the single-CGU rebuild uses Xa/Xb and Tr/Tr2 so the two Zr
  drops stay distinct, and LLVM merges the two identical Box<dyn> pad callees into one function. 36 / 34 direct
  callers; besides other FDEs without consensus Location references they include the registered consensus windows
  0x2aa2190, 0x2aaa060, 0x2c8e090 and 0x2c928c0.
* Allocator placement (fourteenth follow-up): #[global_allocator] moved from src/main.rs into the up crate. With the
  allocator in the same crate, __rust_dealloc is inlined into <Box<dyn T> as Drop>::drop before that function is
  considered for the (cold) landing pads, so it stayed out of line there (68/201 bytes equal); with the allocator in
  another crate the pads inline it as #115 does (156 occurrences of the inlined pad sequence in #115, 2 out-of-line
  copies). All earlier windows of this packet still reproduce after the move (offline.log).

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
* What the +0x20 field type is: its Drop impl 0x15516f0 takes a global lock and hashes with
  pi-digit hash constants (0x243f6a8885a308d3, 0x13198a2e03707344); the stand-in U only reproduces that it is an out-of-crate Drop.
* The real type behind F (0x4d8 bytes, drop 0x5a5b3b0) and why it has no niche in the outer
  future; the UnsafeCell wrapping is only a way to reproduce that property.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-nested-future-drop-bytes/rebuild.py
    python3 -m pytest -q tests/test_node115_consensus_nested_future_drop_bytes.py
