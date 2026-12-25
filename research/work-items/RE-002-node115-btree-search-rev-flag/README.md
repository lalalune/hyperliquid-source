# RE-002 #11390: BTreeMap search_tree for a reverse-ordered one-byte key (0x1d660c0, 0x4d387b0)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses. Static analysis only: nothing from the node is executed. No gate is requested.

## Result

Two functions of 247 bytes each, NodeRef::search_tree at 0x1d660c0..0x1d661b7 and its copy at 0x4d387b0..0x4d388a7
(the second crate copy), are byte-identical to the body rebuilt from [harness/rev-flag](harness/rev-flag)
(247 of 247 raw bytes; the body has no relocation fields). check.py rebuilds it at 16 codegen units through the
unit-sweep wrapper and compares it with the shared checker of [unit-sweep](../RE-001-node115-unit-sweep/).

The key type is a stand-in with the layout and ordering seen in the body: one byte, 0 / 1 is a bool payload,
2 (the niche) is a unit variant, ordered With(true) < With(false) < Empty. The source shape that gives the
node code is Reverse<Kind>, where Kind is a derived enum with the variants Empty and With(bool) in that order.
The value is Vec<u64> (24 bytes: the edges start at node +0x120). Component foundation, dependency rust-alloc:
the only callers are the L1Map entry 0x2dba5e0 and its copy 0x4dc9640 (node115-foundation-entry-layout3-2dba5e0,
RE-001-foundation-entry-2dba5e0).

## Observed

- The search key is read by reference (movzx edi, byte [rcx]); keys are bytes at node +0x114, len at +0x112.
- The node computes the result for a node key Empty before it branches on the search key (cmp dil,2; setne cl;
  neg cl): the order of the two discriminants is evaluated as a subtraction, not folded to a constant.
- A search for Empty scans for an equal key and otherwise descends at the last edge, so Empty is the greatest key.

## Controls

[controls.py](controls.py) rebuilds edited copies; [offline.log](offline.log) has its output. The derived enum
without Reverse, Reverse<Option<bool>> (core has a hand-written Ord for Option) and the layout witness of the
caller packet (derived enum with With(Reverse<bool>) first, then Empty) all give other search bodies. In a
rustc-only probe of the caller packet (not committed) codegen units 2 to 32 all gave the witness a 251-byte
search and 1 unit inlined it, so the difference comes from the source of Ord, not the unit split.

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-btree-search-rev-flag/harness/rev-flag/Cargo.toml
    python3 -B research/work-items/RE-002-node115-btree-search-rev-flag/check.py --out work/rev-flag
    python3 -B research/work-items/RE-002-node115-btree-search-rev-flag/controls.py --out work/rev-flag-controls
    python3 -B -m unittest tests.test_residual_unit_sweep_115

## Unknowns

- The real key type and its first-party name. Only its byte layout and ordering are fixed by this body; any type
  with this layout whose Ord compiles to the same code would do.
- Whether the caller entry 0x2dba5e0 also reproduces with this key (it was matched with the other witness).
