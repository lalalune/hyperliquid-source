RE-002 · node #115 drop of a struct holding two L1Map values (1 function)
=========================================================================

- Component: node runtime (owners.tsv lead component:node-runtime, rule callers-first-party; its one caller is the call
  at 0x2cc02ba). Dependency rust-core: the code is `core::ptr::drop_in_place` glue. Issue 11390 (rust-core-p05 part list).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 standard library; the map is the repository source
  [src/node115-base/src/l1_map.rs](../../../src/node115-base/src/l1_map.rs) (`L1Map::Small(VecDeque<(K, V)>)`,
  `L1Map::Large(BTreeMap<K, V>)`), included unchanged by [probe/probe.rs](probe/probe.rs).
- Claim status: observation for the byte comparison and the relocation outcomes; inference for the outer type. Partial,
  no gate change.

Result
------

| Address | Bytes | Probe type | Build |
|---|---:|---|---|
| 0x2c94910 | 394 | `drop_in_place::<Option<Two>>`, `struct Two { a: M, b: M }`, `M = L1Map<[u8; 20], [u64; 9]>` | 4 and 16 codegen units, ThinLTO |

`packet.py --check` ([offline.log](offline.log)): 1 function, 394 bytes, 366 raw-equal, 0 differences outside 7
relocation fields; controls reject 22 one-bit changes and 1 one-byte shift. The nearest-label column of the part list
called this function an h2 `FramedRead` drop; the bytes show the map pair instead.

Observations
------------

- The first map capacity word carries the `Option` niche (0x8000000000000001 = None, 0x8000000000000000 = the
  tree arm). Each ring arm frees `cap * 96` bytes (20-byte key, 4 bytes padding, 72-byte value); each tree arm builds
  the `IntoIter` on the stack and loops on `dying_next` until it returns no handle (keys and values need no drop).
- Relocation outcomes (records.json): `_rjem_sdallocx` (twice), `_Unwind_Resume`, `panic_in_cleanup` and the
  cleanup call to `drop_in_place::<L1Map<[u8; 20], [u64; 9]>>` resolve to equal node bytes; the latter is node
  0x2c87af0 (already registered by RE-002-node115-l1map-drop-layouts, 171 bytes). The two `dying_next` calls go to
  0x2448aa0, already registered as that function (wave 20); the `dying_next` compiled by this probe has a different
  body (766 bytes differ), so those two fields are credited only as calls to a registered window of that name.
- The probe keeps `<IntoIter<K, V> as Iterator>::next` referenced, as RE-002-node115-l1map-drop-layouts does; without
  it `dying_next` is inlined into the map drop and the struct drop no longer matches.

Inferences and unknowns
-----------------------

- `Option<Two>` with two map fields reproduces the bytes; the bytes do not name the node type or its fields, and a
  tuple or another struct with the same layout may give the same code. The key and value types are layout stand-ins
  (a 20-byte key and a 72-byte value, neither with drop glue).
- Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

Reproduce
---------

    bash research/work-items/RE-002-node115-p05-l1map-pair-drop/build.sh OUT
    python3 -B research/work-items/RE-002-node115-p05-l1map-pair-drop/tools/packet.py research/work-items/RE-002-node115-p05-l1map-pair-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-p05-l1map-pair-drop/tools/packet.py research/work-items/RE-002-node115-p05-l1map-pair-drop --check
    python3 tools/run_tests.py --only tests/test_node115_p05_l1map_pair_drop.py

tools/ is copied unchanged from RE-007-node115-container-drops. Nothing is downloaded.
