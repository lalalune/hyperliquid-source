# RE-001 node 115: Vec<DelayedAction>::clone (0x5b43ab0)

Status: one new relocation-qualified window, 659 B at 0x5b43ab0..0x5b43d43 (633 B raw-equal, 32 B in 8 relocation
fields, 627/627 non-relocation bytes equal). The code is alloc Vec<T>::clone (rustc 1.95.0) with the element's
derive(Clone) inlined and Action::clone called out of line. It is tagged dependency rust-alloc under abci, the
component of the delayed-action state that holds these vectors (L1Map<Time, Vec<DelayedAction>>; the DelayedActions
serializers are registered under abci in fp-abci.json).

## Observations (from the 115 bytes; see offline.log and windows.json)
- 0x5b43ab0 is a complete .eh_frame FDE of 659 B. It allocates len*0x148 bytes and copies 328-byte elements.
- Per element: the 20 bytes at +0x110 are read before the call; Action::clone 0x5b3ea20 (registered,
  node115-aw-aclone-5b3ea20) clones +0x10 into a stack temporary; the Option tag at +0 is tested (cmp dword, 1) and the
  value at +8 read only for Some; then +0x100 (16 B), +0x124 (1 B) and +0x125..+0x146 (33 B) are copied.
- Six direct callers: 0x4fd0969, 0x4fd0a28, 0x4fe097c, 0x4fe0a48 (VecDeque clone folds) and 0x520f6f7, 0x520f8b8
  (BTreeMap clone_subtree), all registered as row clones inside L1Map::clone. The unwind path calls 0x5b25e50,
  registered as drop_in_place::<Vec<T>> for 0x148-byte elements (node115-vecdrop-variant-5b25e50); the probe's own
  drop_in_place<Vec<DelayedAction>> sits at the same call, so the destination binds by type.

## Method
probe/ is a rustc 1.95.0 bin crate (jemalloc, thin LTO, overflow checks, codegen-units 16, legacy mangling). The
element is the DelayedAction field list of RE-010-node115-exchange-state-clones/harness/src/misc.rs (user, action, id,
is_frontend, expires_after, broadcaster), with ExpiresAfter from RE-008-i3912-oid-global-set-readers/multi.rs, and the
Action enum is the reconstructed one of RE-005-i3912-action-clone (harness/action_traits_crate, path dependency).
build.py --build extracts the post-ThinLTO body of the Vec<T>::clone that calls Action::clone into bodies.bin;
--match compares it with every .text FDE of the same length (relocation fields masked) and records the relocation
destinations; --register writes research/byte-windows/abci-delayed-action-vec-clone.json. Only one FDE matches.

## Negative controls (offline.log)
- codegen-units 1: the body becomes 602 B.
- variants.py: a 240-byte stand-in Action enum with an opaque out-of-line clone (the stand-in of the exchange-state
  harness) gives 435 B: the Option is then copied whole and the element written by one 0x148-byte memcpy. The real
  Action type is what gives the node's shape. Dropping is_frontend gives 630 B.
- expires_after as Option<u64> compiles to the same bytes as Option<ExpiresAfter>, so this window does not fix
  whether the newtype is there.

## Inference and unknowns
- Type and field names are inferred from the earlier packets named above; the window fixes the layout and the clone
  order, not the names. The 33-byte tail fits DelayedActionBroadcaster { Evm(B256), Broadcaster(User) } (tag + 32 B).
- The relocation destinations of malloc, memcpy, handle_error and panic_in_cleanup are GOT/PLT entries resolved by
  build.py; they are not separately registered windows.

Reproduce from the repository root: python3 research/work-items/RE-001-node115-abci-delayed-action-vec-clone/build.py --build,
then --match; python3 research/work-items/RE-001-node115-abci-delayed-action-vec-clone/variants.py;
python3 tools/run_tests.py --only tests/test_delayed_action_vec_clone_115.py. Static only: the captured binary is read,
never executed.
