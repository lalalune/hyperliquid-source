RE-001 i3912: 112-byte IndexMap bucket clone_into (0x5b53c40)
==============================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
the captured node was never executed. Found from the action-wire part 5 list (#3912).
Component: foundation, dependency rust-alloc (std `<[T] as SpecCloneIntoVec>::clone_into` for an indexmap 2.7.1 `Bucket<K, V>`).
Not first-party credit.

Observation
-----------

- 0x5b53c40 (1116 B) is the outer clone_into of a nested IndexMap clone. It calls the inner `IndexMap::clone` 0x4ed3490 out of
  line (whose callee is the 72-byte inner clone_into 0x5b54a80, packet RE-001-i3912-p05-indexmap-clone-into-72). Its caller
  chain is IndexMap clone 0x4ed3650, called from the derived Clone of a large state struct 0x5b45e30 (not identified).
- Bucket layout read from the loops: the value (80 B) at +0, with an IndexMap (72 B) at +0 and a u64 at +0x48; hash at +0x50; a
  20-byte key at +0x58 (copied as 16 B + 4 B). The u64 at +0x48 is loaded before the inner clone call and stored after it, so it
  is part of the value and cloned first. The clone_from loop drops the old inner map inline.
- `harness/` (rustc 1.95.0, thin LTO, 4 codegen units, tikv-jemallocator 0.6.0) builds the clone of
  `IndexMap<[u8; 20], Wrapped(u64, IndexMap<u64, (NonZeroU64, u64, u64, u64, u64, u64, u32)>)>` (derived Clone), with a direct
  hashbrown 0.15.2 dependency (default features), a never-inlined inner clone user and by-value drop users of the inner map.
  Its outer clone_into equals 0x5b53c40 outside 17 relocation fields (1061 of 1116 bytes raw-equal; the operand check finds the
  same callees). A fresh second build reproduces it (offline.log).

Negative results (offline.log)
------------------------------

- Without the direct hashbrown dependency (hashbrown only through indexmap with default features off) the outer is 1003 B:
  the inlined drop of the old inner map loses the raw/mod.rs overflow checks, the size==0 test and the run-time jemalloc
  alignment flag that #115 keeps.
- `Wrapped(Inner, u64)` (u64 declared second; the memory layout is the same) gives 1100 B: the u64 is loaded after the call.
- 16 codegen units give 1132 B (0x46c). 3 units give 1116 B as well.
- Earlier probes that read the u64 at +0x48 as part of a 28 or 32-byte key (notes of action-wire-p05, run 19) stayed at about
  0.65 structural similarity.

Limits
------

- The body fixes the bucket layout and the clone order (u64 before the map), not the node K and V. The label says the instance
  is a layout stand-in. The inner value type is the stand-in of the 72-byte packet. The company functions, the direct hashbrown
  dependency and the unit count are a build device, not a claim about the node build; the hashbrown default features are
  consistent with other #115 hashbrown 0.15.2 code (shared findings, 2026-12-24).
- Relocation fields stay masked. No gate changes.

Reproduce
---------

    cd research/work-items/RE-001-i3912-p05-indexmap-clone-into-112/harness
    RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<dir> cargo +1.95.0 build --release --offline
    cd ../../../..
    python3 research/work-items/RE-001-i3912-p05-indexmap-clone-into-112/clone112.py --verify --rebuild <dir>/release/deps
