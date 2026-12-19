RE-002 · node #115 drop of the PerpDex-owning state struct rebuilt (10 of 13 copies)
==================================================================================

- Component ID: rust-core dependency code (issue 11390, "Drop glue without a location", part of 3929); owner
  foundation (the struct holds the PerpDex, SubAccountTracker, Bridge2, Staking and HyperEvm values whose drops are
  registered as foundation windows).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) standard library; probe in [probe/](probe/).
- Claim status: observation for the byte comparisons and target facts; inference for the stand-in types and for
  the field names taken from other packets' registry labels. Partial for #11390: no gate change.
- Scope included: the four drop families the issue lists as `0x2ac3a80` (3,464 B x4), `0x2a9ff60` (3,464 B x2),
  `0x18802e0` (3,451 B x4) and `0x3007980` (3,627 B x3). Registered: the first three, 10 windows, 34,588 bytes.
  Excluded, reported only: the 0x3007980 family (0x3007980, 0x3cf1010, 0x3f22170), not reproduced.

Evidence
--------

Target observations, re-derived by [verify.py](verify.py) from the pinned binary:

- 0x2ac3a80 receives the box pointer itself (callers such as 0x2a93bed load it from a field with `mov` and pass it
  in rdi), drops 30 fields and frees 0x42c8 bytes with flags 0 (`jmp` to `_rjem_sdallocx` on the normal path, a
  call before `_Unwind_Resume` on the cleanup path). The drop order differs from the offset order, so the struct is
  `repr(Rust)`: +0x0, 0x3ac0, 0x3ad8, 0x3af0, 0x3c58, 0x41e8, 0xba0, 0x3f08, 0xd88, 0x3ce8, 0x3f88, 0x3fa8, 0x3fc8,
  0x1108, 0x3d40, 0x3ff8, 0x4018, 0x4038, 0x4058, 0x40a0, 0x40c0, 0x4250, 0x37f0, 0x4138, 0x3d78, 0x3858, 0x3d98,
  0x3e50, 0x3908, 0x4278.
- 15 fields are dropped by an out-of-line call with rdi = rbp + offset (+0x0 by 0x2ac4810, +0xba0 0x2aafd80,
  +0xd88 0x2ab7b50, +0x1108 0x2ab4180, ...); the other 15 are inline: a `Vec` of 0x200-byte elements each dropped by
  `drop_in_place::<PerpDex>` (0x230c6f0) and freed as `cap << 9`, a `Vec` of 0x120-byte elements, a B-tree map
  at +0x41e8 (an `IntoIter` built on the stack, `dying_next` in a loop), ten ring-or-B-tree values whose capacity niche
  1 << 63 selects the map (ring entries of 48, 48, 40, 56, 56, 80, 304, 41, 48 and 32 bytes), a `VecDeque` of
  40-byte entries holding a `Vec` of 96-byte values at +0x10, and an `Option<Box<dyn _>>` at +0x4278. The landing
  pads call the registered out-of-line drop of each inline field (verify.py lists them).
- 0x2ca6e30, 0x2e02d90 and 0x5a57e10 are the same instructions; only call and GOT displacements differ. At each
  out-of-line field they call a function of the same FDE size as 0x2ac3a80's callee (29 of 29 calls).
- 0x2a9ff60 and 0x5634bf0 are the same instructions with every field from +0x37f0 on moved down by 0x1b20 bytes
  and a 0x27a8-byte box; the field at +0x1108 is dropped by `drop_in_place::<HyperEvm>` (0x2ac2800), so the struct
  is generic over that field (a 0x26b0-byte block-building context in 0x2ac3a80, HyperEvm here).
- 0x18802e0, 0x1d990c0, 0x2c881e0 and 0x4854da0 (3,451 B) touch the same offsets as 0x2a9ff60 and free no box: they
  are `drop_in_place` of the HyperEvm instance itself; the 13 missing bytes are the box free.
- Field names, inference from the registered labels of the callees at the same positions in 0x3007980: +0xba0
  `Bridge2`, +0x3c58 `SubAccountTracker`, +0x3ce8 `TwapTracker<PerpMarket>`, +0x3d98 and +0x3e50
  `HashSignatureTracker<AbciDigest>`, +0x3f08 `Staking`, +0x1108 `HyperEvm`, +0x3ac0 a `Vec` of PerpDex.

Implementation and comparison
-----------------------------

[probe/main.rs](probe/main.rs) declares `Outer<B>` with the 30 fields in drop order. Fields the node drops out of
line are leaves: a payload of the right size whose `Drop` calls a function named after the node callee
(`n115_2ab4180`, ...). Inline fields use library types with layout stand-ins (`Vec`, `VecDeque`, `BTreeMap`, an
enum `Mod<D, M>` of a ring or a map). Rustc places 8-aligned fields by largest niche, then niche offset, then
declaration order; four niche classes give every node offset (checked by `offset_of!` with `--cfg layout`):

    class A (u64-tagged one-variant enum first, 2^64 - 1): +0x0 0xba0 0xd88 0x1108 0x37f0 0x3858 0x3908
    class B (a capacity, 2^63):                            +0x3ac0 0x3ad8 0x3af0 0x3c58 0x3ce8 0x3d40 0x3d78 0x3d98 0x3e50
    class C (a capacity with one value taken, 2^63 - 1):   +0x3f08 0x3f88 ... 0x40c0 0x4138
    class D (a bool at +0x18, then the Box<dyn> option):   +0x41e8 0x4250 0x4278

Three build facts were needed, found by builds (recorded, not proof of the node's crate graph): (1) the ring at
+0x3fc8 and +0x4058 must be a real `VecDeque` of droppable pairs (`(u64, (Option<Vec<[u64; 3]>>, u64))`, and the
304-byte key/value pair), whose `<VecDeque as Drop>::drop` stays out of line; with a leaf stand-in the field drop
costs 275 against LLVM's threshold of 250 and is not inlined; (2) two other consumers of the 304-byte map keep
`drop_in_place::<btree_map::IntoIter<..>>` out of line (without them 3,368 bytes); (3) the ring at +0x4018 is a
leaf that takes the ring by shared reference, so the capacity stays in a register across the call.

`tools/packet.py --check` (run by verify.py):

    check: 10 functions, 34588 bytes, 31168 raw-equal, 0 differences outside 956 relocation fields
    operands: {'stand-in': 380, 'equal': 466, 'registered': 110} ; controls: 1728 one-bit changes and 10 one-byte shifts rejected

`equal` fields are `_rjem_sdallocx`, `panic_in_cleanup`, `_Unwind_Resume` and probe callees whose bodies equal the
node's: 13 of the 14 landing-pad drops of inline fields (for example +0x3fc8 equals 0x2ab8090, 322 B, and +0x4058
equals 0x2abe6e0, 200 B; +0x4018's 0x2ab9b80 is only registered) and the ring drop 0x24fe430. `registered` fields reach registered `dying_next`, `<VecDeque as Drop>::drop` and B-tree drop
windows. `stand-in` fields are the leaf calls: in 0x2ac3a80 and 0x2a9ff60 each reaches the named address; in the
other copies they reach that copy's own field drop (records.json says which, and whether it is registered).

Not reproduced: the 0x3007980 family (3,627 B x3). It is also `drop_in_place` of the HyperEvm instance (same
offsets, no box free) but drops the maps at +0x3fa8 and +0x3ff8 through out-of-line B-tree drops (0x3938130,
0x3932310) and inlines differently; this probe gives 3,451 bytes there.

Reproduce
---------

    bash research/work-items/RE-002-node115-perpdex-owner-drop/build.sh OUT
    python3 -B research/work-items/RE-002-node115-perpdex-owner-drop/tools/packet.py research/work-items/RE-002-node115-perpdex-owner-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-perpdex-owner-drop/verify.py

rustc 1.95.0, opt-level 3, overflow checks, v0 symbol names; `probe/dep.rs` (the jemalloc-ABI global allocator of
RE-002-node115-alloc-partials) is an rlib with 1 codegen unit, `probe/main.rs` is linked with ThinLTO for 1 and 16
units (the matches come from the 16-unit build). Tools are copied from RE-002-node115-deque-pair-vec-drop. Nothing is
downloaded. Raw output: [offline.log](offline.log).

Results and limitations
-----------------------

10 windows, 34,588 bytes, new (rust-core, foundation). No gate change; total_function_windows unchanged.
Unknown: the real field types (only layouts, drop order and callees are established) and the context that gives the
0x3007980 family its inlining. Unregistered callees named by stand-ins: 0x2ac4810 (+0x0), 0x2ab59f0 (+0x3af0) and
0x22fb890 (the 0x120-byte element), and their copies.
Next question: rebuild 0x3007980 with map types whose B-tree drop stays out of line at +0x3fa8 and +0x3ff8.
