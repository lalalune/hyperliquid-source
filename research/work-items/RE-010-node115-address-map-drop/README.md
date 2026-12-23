RE-010-node115-address-map-drop

Node #115 0x2479560 (287 B, FDE extent) is <alloc::collections::BTreeMap<[u8; 20], Val> as Drop>::drop,
rebuilt from probe.rs with cargo 1.95.0 (cdylib, thin LTO, codegen-units 16, overflow checks, jemalloc
0.6.0). verify.py rebuilds it and compares with the target: equal outside relocation fields (287 B,
275 raw-equal). Owner: component node-runtime (function-owner table rule callers-first-party, 2 callers);
the code is std drop glue, so the window carries dependency rust-alloc.

Observations (from the target)
- The callee 0x2443df0 is IntoIter::dying_next (already registered as node115-w20-sysroot-mono-2443df0);
  it allocates leaves of 0x5b8 B and internal nodes of 0x618 B, with len at +0x5b6 and edges at +0x5b8.
  With 11 values of 0x70 B at +0 and the parent pointer at +0x4d0, the 11 keys take 0xdc B: 20 B each.
- Each value holds a Vec at +0 whose 0x90-byte elements own one byte buffer (capacity +0x20, pointer
  +0x28, freed with size = capacity, flags 0); the element buffer is freed with capacity * 0x90.

Inferences
- Key [u8; 20] (an address), Val = repr(C) { items: Vec<Elem>, rest: [u64; 11] },
  Elem = repr(C) { head: [u64; 4], name: String, tail: [u64; 11] }: sizes and drop offsets match the
  target; the Copy fields' real types and all names are unknown.
- #115 inlines the IntoIter drop loop and the Vec<Elem> drop into this function. A second IntoIter
  consumer for the same K/V (for (k, v) in map) keeps IntoIter::drop out of line and gives a 96-byte
  BTreeMap::drop instead (verify.py --forms, offline.log).

Commands: python3 verify.py --self-test (records against the target, 7 negative controls),
--rebuild (body rebuilt identical), --forms (negative source form), --generate.
