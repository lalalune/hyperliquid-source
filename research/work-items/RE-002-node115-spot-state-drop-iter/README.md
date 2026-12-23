RE-002 · node #115 drop of the spot clearinghouse state, by-value-iterator context (2 functions)
===============================================================================================

- Component ID: risk state, rust-core drop glue (issues 3916, 3929 and 11390); owner risk, as in
  [RE-007-node115-spot-state-drop](../RE-007-node115-spot-state-drop/). Worker rust-core-p07.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2,
  tikv-jemallocator 0.6.0, locked in [probe/Cargo.lock](probe/Cargo.lock); probe code in [probe/](probe/) (MIT).
- Claim status: observation for the byte comparisons and callees; inference for the stand-in types and every field
  name. Partial, no gate change.

Registered: 2 windows, 7,364 bytes, shard `research/byte-windows/dep-rust-core-spot-state-iter-drop.json`
------------------------------------------------------------------------------------------------------------

| Function | Bytes | Callers |
|---|---:|---|
| 0x4dfba20 | 3,682 | 0x4de9513, 0x4dea563 (in 0x4de94a0, exchange state drop, HyperEvm instance) |
| 0x5a55f50 | 3,682 | 0x5a52a73, 0x5a53ac8 (in 0x5a52a00), 0x5a58c13, 0x5a59082 (in 0x5a58ba0, locus drop) |

Both pass `rdi = locus + 0x80`, the field that RE-007 identified as the 0x5f0-byte spot clearinghouse state.
Together 6,707 of 7,364 bytes are raw-equal and there are 0 differences outside the 190 relocation fields (`packet.py --check`, [offline.log](offline.log)).

Observations
------------

RE-007 rebuilt the same state at 0x2ac0ff0 (3,602 bytes) and recorded that these two siblings drop the same offsets
but inline the tree of the 0xa8-byte market rows (+0x318) as a by-value iterator drop (0x5255470), which its build
did not reproduce. Its nested market table drop 0x4872980 already shows that context; it comes from a row type whose
map has iterating consumers (`V168x`).

This probe is RE-007's probe with one change: `Spot` takes the market row type as a parameter and the probe also
compiles `drop_in_place::<Spot<V168y>>`, where `V168y` is a new row type of the same layout with its own two
iterating consumers. With `V168x` itself the market table drop has two users and stays an out-of-line call
(1,730 bytes in a first attempt, not committed as a window); with its own row type it is inlined and the body is
3,682 bytes. The other types and offsets are RE-007's, unchanged.

Relocation outcomes in [records.json](records.json), per function 95 fields: 64 equal (sdallocx, panic_in_cleanup,
_Unwind_Resume, compiled callee bodies equal at the destination, data), 12 stand-ins and 19 calls to a registered
window. The stand-ins are named after RE-007's lower-half callees; here each destination is the upper-half copy of
that field drop (records.json names it, e.g. n115_23093f0 -> 0x5b1c8c0, n115_2abf280 -> 0x4dfb0d0 / 0x5a54ca0,
n115_2a92e30 -> 0x4de6800 / 0x5a39c10), so these fields are checked only as references to those windows.

Inference and unknowns
----------------------

Field and type names are labels carried over from RE-007. Only layout, drop order, the inlining context and callees
are established. The extra consumers are a build condition, not a claim about the node's call graph or crate split.

Reproduce
---------

    bash research/work-items/RE-002-node115-spot-state-drop-iter/build.sh OUT
    PYTHONPATH=tools python3 -B research/work-items/RE-002-node115-spot-state-drop-iter/tools/packet.py research/work-items/RE-002-node115-spot-state-drop-iter --rebuild --objects OUT/objects
    PYTHONPATH=tools python3 -B research/work-items/RE-002-node115-spot-state-drop-iter/tools/packet.py research/work-items/RE-002-node115-spot-state-drop-iter --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from RE-007.
