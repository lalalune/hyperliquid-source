# RE-009 / foundation dependency: IndexMap<u64, u64, FxBuildHasher>::insert at 0x2a8d340

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and
locally built Rust only. MIT.

## Result

The [harness](harness/src/lib.rs) builds indexmap 2.7.1 with rustc-hash 2.1.0 under Rust 1.95.0 and
forces one out-of-line instance of IndexMap::insert through a static function pointer.
[verify.py](verify.py) compares it with 0x2a8d340..0x2a8d376: 54 bytes, 50 raw-equal, 0 differences
outside relocation fields; the one relocation is the call to IndexMapCore::insert_full 0x26edfe0
(924 B, registered separately). Raw log: [offline.log](offline.log). Not registered before.

## Observed and inferred

- Observed: FxHasher multiply by 0xf1357aea2e62a9c5 and rotate left 20, the rustc-hash 2.1.0 finish,
  then insert_full with an output slot on the stack; the function returns words 1 and 2 of that slot.
- Inferred: key u64 and an 8-byte value without a niche, returned as Option of the old value. A value
  type other than u64 with the same size and ABI, for example i64, would give the same bytes.
- Callers 0x23eead7 and 0x23f3b78 are not identified here.
- This is published-crate code: tagged dependency indexmap, component foundation, not first-party credit.

## Replay

    python3 -B research/work-items/RE-009-i3923-indexmap-u64-insert-115/verify.py --rebuild --self-test
