# RE-001 node 115: derived Clone of a recursive 168-byte node type (0x5b3fd50)

Status: one new relocation-qualified window, 971 B at 0x5b3fd50..0x5b4011b (908 B raw-equal, 80 B in 20 relocation
fields, 891/891 non-relocation bytes equal). Partial for its component: the real type name and owning crate are not identified.

## Observations (from the #115 bytes, see offline.log)
- 0x5b3fd50 is a complete .eh_frame FDE of 971 B. It clones a 168-byte value: three String clones, an inlined
  Vec<Self>::clone whose elements are cloned by a recursive call to 0x5b3fd50, two f64, a 32-byte Copy field, four
  one-byte flags, a u8 and a 17-byte field copied as Option<[u8; 16]>.
- Direct callers: 0x5b03cf2 (in 0x5b03bb0, reached from Vec::retain 0x5b2bc20 in the order-book area), 0x5b497d1
  (Vec<N>::clone 0x5b49740, already registered as node115-alloc-vec-clone-5b49740) and the function itself.
  The unwind path calls 0x5b24900 (registered).

## Method
probe/ is a rustc 1.95.0 bin crate (jemalloc, thin LTO, overflow checks, codegen-units 16, legacy mangling) holding a
layout-equivalent stand-in derive(Clone) struct N (field kinds and order read from the code). build.py --build extracts
the post-ThinLTO object bodies into bodies.bin; --match compares each body with every .text FDE of the same length,
relocation fields masked, and records the relocation destinations; --register writes the shard
research/byte-windows/l1shared-node-tree-clone.json. Only the node_clone body is registered. The Vec<N>::clone body
(298 B) matches 0x5b49740, which another packet already registered: it is kept as a control and adds no credit.

## Negative controls (offline.log)
- codegen-units 1: the Vec<N>::clone companion body is no longer emitted as a separate function.
- variants.py: changing one field kind keeps the length 971 but leaves 6, 12 or 32 non-relocation differences;
  only the committed stand-in gives 0.

## Unknowns
- The real Rust type (a recursive tree node: text fields, a children Vec, two f64) and the crate that defines it.
  The component tag l1-shared follows the callers; it is not a proven owner.

Reproduce from the repository root: build.py --build, then build.py --match (paths relative to the root), and
python3 tools/run_tests.py --only tests/test_node_tree_clone_115.py. Static only: the captured binary is read, never executed.
