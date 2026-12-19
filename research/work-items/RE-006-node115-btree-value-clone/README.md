# RE-006: derived Clone of a BTreeMap value struct (0x51f6cc0)

Issue 3915 (orderbook part p02). One node #115 window, 473 B, compiled from source with rustc 1.95.0
(opt-level 3, ThinLTO, codegen-units 16, overflow checks, tikv-jemallocator 0.6.0 as global allocator).
It is byte-equal to the target outside its 14 relocation fields (418 B raw-equal); see offline.log.

## Observations (offline.log)
- 0x51f6cc0..0x51f6e99 (473 B, one FDE) has two direct callers, 0x522fec1 and 0x52300ef, both inside the
  registered BTreeMap clone_subtree 0x522fde0 (context.py). So it is the Clone of a BTreeMap value type.
- The body copies a 0x70-byte struct: String at +0x00 and +0x18 and Option<String> at +0x48 cloned inline
  (jemalloc _rjem_malloc + memcpy), the field at +0x30 cloned by an out-of-line call to 0x5b48650, and
  12 bytes at +0x60..+0x6c copied as a u32 at +0x68 then a u64 at +0x60. Landing pads free the clones
  already made with _rjem_sdallocx.
- verify.py: harness symbol <S as Clone>::clone is 473 B and byte-equal outside its relocations; its
  call to Vec<String>::clone resolves to a compiled body that is byte-equal to 0x5b48650 (callees_equal=1;
  0x5b48650 is already registered as a rust-alloc window). The other 13 relocations are GOT/PLT imports
  (allocator, memcpy, handle_error, _Unwind_Resume). The five damaged copies are rejected and a clean
  rebuild reproduces the stored body.

## Inferences
- The source is #[derive(Clone)] over a struct with fields String, String, Option<String>, Vec<String> (or
  another 24-byte type whose Clone is that Vec<String> clone) and a 12-byte Copy field.
- The 12-byte Copy field is a stand-in: the harness uses [u32; 3]. In exploratory builds (not part of
  offline.log) separate u64 and u32 fields gave the same size with the two stores in the other order,
  and the system allocator gave different cleanup calls. The real field type is not known.

## Not shown
- The struct name, its field names and its owner. The map clone is reached from 0x5b41380 (a hashbrown
  table clone) called inside 0x55ea030, which the orderbook lead notes as a large state Clone
  (probably exchange, not proved). The window is therefore registered under component foundation
  with no owner claim. It is first-party derive output, not upstream library code.
- The key type of the map (the harness uses u64); only the value Clone is registered.
- Literal operands: there are none in this body (literals_equal=0).

## Reproduce
    python3 research/work-items/RE-006-node115-btree-value-clone/verify.py --self-test --rebuild
    python3 research/work-items/RE-006-node115-btree-value-clone/context.py
    python3 research/work-items/RE-006-node115-btree-value-clone/register.py   # from the repository root
    python3 tools/run_tests.py --only tests/test_btree_value_clone_115.py
