RE-002 · node #115 enum drop glue rebuilt from layout-equivalent probe types
==========================================================================

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is never executed.

What this packet shows
----------------------

19 complete `.text` FDEs, 4,771 bytes, fourteen of them on the `rust-core-p04` part list, equal the compiled
`core::ptr::drop_in_place` of probe enums and structs in [probe/main.rs](probe/main.rs) outside 167 relocation
fields; 4,151 bytes are raw-equal. They are five shapes, each copied in five or three codegen units.

Shape 1: 0x2abace0, 0x2c9e520 and 0x5a510e0, 153 bytes each.

Observed layout, from the node code: a u32 at +0 whose values 0 and 1 belong to an inner enum
dropped out of line, by 0x2ab9750, 0x2c9d280 and 0x5a50650 in the three copies. Value 2 is a variant with
a Box at +0x30, passed by value to 0x2ac3a80, 0x2ca6e30 and 0x5a57e10, and a struct at +0x8 with a
String at +0, an 8-byte field without drop glue at +0x18 and an Arc at +0x20, whose slow path is
0x5a8b8e0 through the GOT. If the Box drop unwinds, the copy calls the out-of-line drop of that struct:
0x2abaac0, 0x2c9dc80 and 0x5a50e20, already registered as `drop_in_place<::InnerPair>`.

Shape 1 probe: `enum E { I(Inner), B(BoxStandIn, InnerPair) }` with
`struct InnerPair { x: NonZeroU64, a: Arc stand-in, s: String }`. The NonZeroU64 is an inference: a
plain u64 or a field declared after the Arc puts the Arc at +0x18 instead of +0x20; a field of the same
niche size declared first keeps the observed order. The real field type and the type names are not known.
The Box argument arrives by value because LLVM promotes the pointer argument of the Box drop; the
stand-in takes the pointer value. Owner per RE-001 owners.tsv: node-runtime, by first-party callers;
the code is compiler drop glue, so the windows carry the rust-core dependency tag.

Shape 2: 0x2a9e540, 0x2c8b4f0, 0x51b5da0, 0x5627440 and 0x5a41e20, 231 bytes each. An Option whose None is
i64::MIN in the first word of a 0xb0-byte value; that value is dropped out of line by 0x2ab4880, 0x2c9a120,
0x51c3960, 0x5635ef0 and 0x5a4d200. At +0xb0 follows a Vec of 0x140-byte rows, each with Strings at
+0x38, +0x50 and +0x68 and no other drop glue. The Vec capacity is tested with a sign test, not an
equality with i64::MIN; the probe gets that only when the Vec shares its niche with two or more dataless
variants, so the probe field is `enum Nb3 { V(Vec), A, B }`. How many dataless variants there are is not
known; two and seven give the same code.

Shape 3: 0x2a961f0, 0x2c84510, 0x51afc90, 0x5622230 and 0x5a3cf10, 164 bytes each, the out-of-line drop of
that enum, which the shape 2 copies call when the first drop unwinds. These five were allocated to
foundation part lists; RE-001 owners.tsv gives node-runtime for all thirteen functions, by their callers.

Shape 4: 0x2abdc20, 0x2ca1990 and 0x2dff5c0, 483 bytes each. A struct with four L1Map-style fields at
+0x108, +0x128, +0x148 and +0x168, each a VecDeque whose capacity niche holds a BTreeMap variant; the
0x38- and 0xc8-byte rows are dropped by the VecDeque drops at 0x24fa3b0 and 0x2501180, the BTreeMaps by
0x247bf30, 0x2470ac0, 0x247c450 and 0x2470560. Then the 0xb0-byte value of shape 2 at +0, dropped by
0x2ab4880, 0x2c9a120 and 0x2df9c40 in the three copies, and at +0xb0 a String with an optional task
reference at +0x40 whose drop calls the first entry of the vtable its first word points to. Drop order
is declaration order: the four fields, the value, then the String struct. The probe puts the struct in its
own module so that its drop glue lands in another codegen unit than the stand-ins; the VecDeque stand-in
then reloads the capacity after the call, as the node does.

Three relocation fields, one per copy, have the outcome registered: the unwind pad calls the out-of-line
drop of the fourth field, which is the registered window at 0x2a9c660, 0x2c895c0 or 0x2ddcb80. The
probe's own drop of that field compiles to 108 bytes instead of 115: the node keeps the capacity in a
register across the VecDeque drop there, the probe reloads it. That callee body is not reproduced here;
packet.json sets any_registered_callee so that tools/packet.py accepts a registered destination whose
label does not name the probe type, and records says so for each such field.

Shape 5: 0x2a9da10, 0x2c8abe0 and 0x5a416b0, 296 bytes each, added on 2026-12-18.

Observed layout, from the node code, of a 0x6b8-byte struct, in drop order: an Arc at +0x6b0 whose slow path
is 0x2ee4040 through the GOT; a Vec of bytes or String at +0x10; a field at +0x130 whose drop is a call
through the GOT to 0x15516f0, a function that removes a lock name and its ordering edges
(registered as node115-fp-lock-registry-15516f0); two 0x2a8-byte values at +0x158 and +0x400 dropped
out of line by 0x2a931a0, 0x2c820f0 and 0x5a39fb0 in the three copies; then an Option at +0x28 whose None
is the value 1,000,000,000 in a u32 at +0x128. Its Some drop is inlined here: a hashbrown table with
48-byte buckets at +0xe0, then the 0xb0-byte value of shape 2 at +0x30, tail-called at 0x2ab4880,
0x2c9a120 and 0x5a4d200. On the unwind path the copies call the out-of-line drop of that Option,
0x2ac80c0, 0x2caaef0 and 0x5a5b1e0, already registered by RE-001-node115-foundation-drop-layouts as the
drop of A97; the probe body of that Option drop equals those destinations, so the field is equal.
16 bytes at +0 and 8 bytes at +0x6a8 have no drop glue.

Shape 5 probe: module sx, struct with fields declared in drop order, plus c0: Option of u64 and c1. The
Option field model A97i is the one of RE-001-node115-foundation-drop-layouts, with the 0xb0-byte value
behind an UnsafeCell so that its niche does not compete with the nanosecond niche. Field order comes from
rustc niche sorting: largest niche first. The node puts the 16-byte field before the String, so its niche
is at least as large: Option of u64 is an inference, not a known type. The Option record comes next, then
the lock field and the 0x2a8-byte values, which therefore have smaller niches than the nanosecond niche
but larger than the Arc, which sits last; the probe gives them a bool niche. These niche sizes are
inferences that reproduce the offsets; the real types are not known. RE-001 owners.tsv gives only
leads for these three: sysroot:core for 0x2a9da10 and 0x2c8abe0, whose single callers are drop glue, and
component:consensus for 0x5a416b0, whose single caller is first-party. The code is compiler drop glue of a
first-party type, so the windows carry the rust-core dependency tag and the packet component, as the
other shapes do.

Not registered: the probe enum G2ab9db0 for 0x2ab9db0 and its three copies, 388 bytes each, a u8-tagged
enum of 37 variants. Its main path is equal instruction for instruction; the unwind pad is not, because
the node inlines the Box dyn free there and this build calls the Box drop out of line.

Outcomes per relocation field: 102 equal (allocator, unwind imports, panic_in_cleanup and drops
compiled in the probe whose bodies equal the destination), 62 stand-in, each naming the address it
stands for, and 3 registered.

Reproduce
---------

    bash build.sh OUT
    python3 -B tools/packet.py . --rebuild --objects OUT/objects
    python3 -B tools/packet.py . --check

`build.sh` uses rustc 1.95.0 with ThinLTO, opt-level 3 and overflow checks, for 1 and 16 codegen units.
`offline.log` is the raw output of these commands. The tools are those of RE-002-node115-rust-core-drop-glue, with two changes in tools/packet.py:
the any_registered_callee option above, and type names may sit in a module of the probe.
