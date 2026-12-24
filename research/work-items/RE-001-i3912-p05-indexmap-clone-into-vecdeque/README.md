RE-001 i3912: IndexMap clone_into for a bucket whose value wraps a VecDeque (0x5b51ee0)
=====================================================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
the captured node was never executed. Found from the action-wire part 5 list (#3912).
Component: foundation, dependency rust-alloc (std `<[T] as SpecCloneIntoVec>::clone_into` for an indexmap 2.7.1 `Bucket<K, V>`).
Not first-party credit.

Observation
-----------

- 0x5b51ee0 (543 B) has one caller, `IndexMapCore<K, V>::clone` 0x4ed25d0 (already registered), whose one caller is the
  exchange-state clone at 0x55ed8b1. The bucket is 64 bytes: a 32-byte value at +0 cloned by `VecDeque<T>::clone` 0x5843970
  (already registered), the hash at +0x20 and a 20-byte key copied as 16 + 4 bytes at +0x28. The old value is freed with
  jemalloc `sdallocx(ptr, cap * 8, 0)`, so the deque items are 8 bytes.
- The clone_from loop clones the value into a temporary and drops the old one, i.e. the default `clone_from` of a derived
  `Clone`, not `VecDeque::clone_from`.
- `harness/` (rustc 1.95.0, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0 as the global allocator) builds
  `IndexMap<Key20, Queue>::clone` with `Key20([u8; 20])` (Copy) and `struct Queue(VecDeque<u64>)` (derived Clone). Its clone_into
  instance is equal to 0x5b51ee0 outside six relocation fields (522 of 543 bytes raw-equal); the operand check finds the same
  callees (VecDeque clone, reserve, jemalloc entry points through the GOT). A second build in a fresh target directory
  reproduces the body (offline.log).

Negative result
---------------

- `VecDeque<u64>` itself as the value gives a 623-byte clone_into (offline.log, v0-named build): it uses `VecDeque::clone_from`.

Limits
------

- The body fixes the bucket layout and that V is a derived-Clone wrapper of a deque of 8-byte items; it does not identify the
  node K (a 20-byte Copy key, the size of a User address) or V. The label says the instance is a layout stand-in.
- Relocation fields stay masked. No gate changes.

Reproduce
---------

    cd research/work-items/RE-001-i3912-p05-indexmap-clone-into-vecdeque/harness
    RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<dir> cargo +1.95.0 build --release --offline
    cd ../../../..
    python3 research/work-items/RE-001-i3912-p05-indexmap-clone-into-vecdeque/clonevd.py --verify --rebuild <dir>/release/deps
