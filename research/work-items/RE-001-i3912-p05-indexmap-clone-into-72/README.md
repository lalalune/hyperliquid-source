RE-001 i3912: 72-byte IndexMap bucket clone_into (0x5b54a80)
=============================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
the captured node was never executed. Found from the action-wire part 5 list (#3912).
Component: foundation, dependency rust-alloc (std `<[T] as SpecCloneIntoVec>::clone_into` for an indexmap 2.7.1 `Bucket<K, V>`).
Not first-party credit.

Observation
-----------

- 0x5b54a80 (307 B) has one caller, `IndexMapCore<K, V>::clone` 0x4ed3490 (already registered), called from the outer
  clone_into 0x5b53c40 (112-byte buckets: a 32-byte key and an IndexMap value; not matched, see the action-wire-p05 notes).
- The bucket is 72 bytes: the value at +0 (a 48-byte block copied in three 16-byte moves and a u32 at +0x30), then hash and key
  at +0x38/+0x40. Neither loop is unrolled. #115 keeps len * 72 in r14 across the reserve call (five saved registers).
- `harness/` (rustc 1.95.0, thin LTO, 4 codegen units, tikv-jemallocator 0.6.0) builds the clone of
  `IndexMap<(u64, u64, u64, u64), Wrapped(IndexMap<u64, (NonZeroU64, u64, u64, u64, u64, u64, u32)>)>`, plus four never-inlined
  functions that drop the inner map by value. Its inner clone_into is equal to 0x5b54a80 outside one relocation field (303 of
  307 bytes raw-equal; the operand check finds the same reserve callee). A fresh second build reproduces it (offline.log).

Negative results
----------------

- The same harness at 16 codegen units gives a 330-byte inner clone_into (offline.log): it recomputes len * 72 after the
  reserve call. In scratch probes (not committed) values without a leading niche (`([u64; 6], u32)`, tuples of u64 and u32,
  NonZeroU32 or char at the end) put hash and key first (wrong layout); the leading `NonZeroU64` gives the #115 layout. Without
  the drop functions every codegen-unit count from 2 to 256 gave 319 or 330 bytes.
- The outer clone_into of this harness (1007 B at 4 units, 1039 B at 16) does not equal 0x5b53c40 (1116 B): #115 keeps a
  hashbrown 0.15.2 overflow check (raw/mod.rs:169) and a run-time jemalloc alignment flag in the inlined drop of the old inner map.

Limits
------

- The body fixes the bucket layout (value first, a leading niche, 48-byte block plus u32), not the node K and V. The label says
  the instance is a layout stand-in. The drop functions and the unit count are a build device to reproduce the register choice,
  not a claim about the node build.
- Relocation fields stay masked. No gate changes.

Reproduce
---------

    cd research/work-items/RE-001-i3912-p05-indexmap-clone-into-72/harness
    RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<dir> cargo +1.95.0 build --release --offline
    cd ../../../..
    python3 research/work-items/RE-001-i3912-p05-indexmap-clone-into-72/clone72.py --verify --rebuild <dir>/release/deps
