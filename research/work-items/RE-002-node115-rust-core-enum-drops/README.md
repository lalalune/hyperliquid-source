RE-002 · node #115 enum drop glue rebuilt from layout-equivalent probe types
==========================================================================

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is never executed.

What this packet shows
----------------------

13 complete `.text` FDEs, 2,434 bytes, eight of them on the `rust-core-p04` part list, equal the compiled
`core::ptr::drop_in_place` of probe enums in [probe/main.rs](probe/main.rs) outside 62 relocation
fields; 2,217 bytes are raw-equal. They are three shapes, each copied in five or three codegen units.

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

Outcomes per relocation field: 48 equal (allocator, unwind imports, panic_in_cleanup and drops
compiled in the probe) and 14 stand-in, each naming the address it stands for.

Reproduce
---------

    bash build.sh OUT
    python3 -B tools/packet.py . --rebuild --objects OUT/objects
    python3 -B tools/packet.py . --check

`build.sh` uses rustc 1.95.0 with Thin<O, opt-level 3 and overflow checks, for 1 and 16 codegen units.
`offline.log` is the raw output of these commands. The tools are those of RE-002-node115-rust-core-drop-glue.
