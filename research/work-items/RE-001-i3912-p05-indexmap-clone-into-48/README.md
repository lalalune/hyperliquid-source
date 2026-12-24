RE-001 i3912: 48-byte IndexMap bucket clone_into (0x5b540a0)
=============================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
the captured node was never executed. Found from the action-wire part 5 list (#3912).
Component: foundation, dependency rust-alloc (std `<[T] as SpecCloneIntoVec>::clone_into`, instantiated for an indexmap 2.7.1
`Bucket<K, V>`). Not first-party credit.

Observation
-----------

- 0x5b540a0 (412 B) has one caller, `IndexMapCore<K, V>::clone` 0x4ed29b0 (already registered), whose one caller is the
  exchange-state clone at 0x55ec769 (the map is the field at state + 0x680). The element stride is 48 bytes; the call at
  +0x176 goes to `RawVecInner::reserve::do_reserve_and_handle` 0x5963a10 with element size 0x30, align 8.
- The first loop (`clone_from` over the common prefix) is unrolled by two; the second loop (extend) is not. Each bucket is
  copied as two scalar qwords at +0x0/+0x8 and two 16-byte blocks at +0x10 and +0x20.
- `harness/` builds `IndexMap<u64, (Option<u64>, u64, u64)>::clone` with the vendored indexmap 2.7.1 / hashbrown 0.15.2 and
  rustc 1.95.0 (thin LTO, 16 codegen units). Its clone_into instance is equal to 0x5b540a0 outside one relocation field
  (408 of 412 bytes raw-equal; the masked field is the reserve call, and the operand check finds the same callee). A second
  build in a fresh target directory reproduces the body (offline.log).

Negative results
----------------

- The same three fields in a derived-`Clone` struct (`Named` in harness/src/main.rs) give a 509-byte clone_into whose extend
  loop is also unrolled by two (offline.log, v0-named diagnostic build). In scratch probes (not committed) a hand-written
  `Clone`, `#[repr(C)]`, a newtype around the tuple, a struct from another crate and a struct shaped like the harness type
  `BackstopLiquidatorTokenParams` (two Option-of-nonzero fields and an Option<u64>) all gave the same 509-byte body. Only a bare
  tuple value kept the field-wise copy of #115. The field layout is the same in both cases (Option at +0, the two u64 at
  +0x10/+0x18, hash at +0x20, key at +0x28).

Limits
------

- The body fixes the bucket layout (16-byte Option-like field, two 8-byte plain fields, 8-byte key) and that the value clones
  like a tuple; it does not identify the node K and V. The label says the instance is a layout stand-in.
- Relocation fields stay masked. No gate changes.

Reproduce
---------

    cd research/work-items/RE-001-i3912-p05-indexmap-clone-into-48/harness
    RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<dir> cargo +1.95.0 build --release --offline
    cd ../../../..
    python3 research/work-items/RE-001-i3912-p05-indexmap-clone-into-48/clone48.py --verify --rebuild <dir>/release/deps
