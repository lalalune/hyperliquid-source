# RE-001 #3929 . L1Map Debug through DebugMap::entries, 0x4e03d60 and 0x2e36800 (2 x 337 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only; the captured binary is never run and the probe is compiled, never run. No gate change.

## Result

Two complete .text FDEs, one distinct body, equal a rustc 1.95.0 ThinLTO object outside relocation fields
(offline.log): 674 bytes, 627 raw-equal, 6 four-byte fields per copy. Both are newly registered in
research/byte-windows/fp-foundation.json as `node115-l1map-debug-entries-4e03d60` and `-2e36800`;
`tools/byte_window_overlaps.py` printed no line that the checkout did not already print.

| #115 FDE | Bytes | DebugMap::entries callee | Incoming reference |
| --- | ---: | --- | --- |
| 0x4e03d60..0x4e03eb1 | 337 | 0x50ed440 (474 B) | RELATIVE slot 0x64bcc58, no direct call |
| 0x2e36800..0x2e36951 | 337 | 0x25f7f80 (474 B) | RELATIVE slot 0x643ba78, no direct call |

rebuild.py checks in #115, for both copies: the `{`, `}` and 46-byte `attempted to finish a map with a partial entry`
literals, the Location (core/src/fmt/builders.rs of rustc 59807616e, line 1201, column 13, path read through its
RELATIVE slot) and the GOT slot of panic_fmt (RELATIVE to 0x1680e80): 10 operand checks. A flipped byte and a
one-byte shift are rejected for each copy (4 negative controls). The entries callees are recorded only: the probe
uses layout representatives, so their bodies differ in size (callee_extent_differs 2).

## Observations

- The body calls Formatter::write_str with `{`, builds a DebugMap, then an iterator of 9 words: a VecDeque
  as two slices (head, len, 96-byte rows, capacity niche 0x8000000000000000 selects the `reeMap branch) or a
  `reeMap range, tag 2 for the ring. It passes it by pointer to DebugMap::entries and inlines DebugMap::finish.
- 0x50ed440 formats the key through a DebugMap::key call (vtable 0x64a1670) and the value through
  0x53d4eb0 (registered as base `<&Signature as Debug>::fmt`), key at +0, value at +0x18 of each 96-byte row.
- Only two source details give the 337-byte body (variants.py, logged): `L1Map::iter` with an `#[inline]` hint
  and the iterator mapped to (key, value) before `entries`. Without the hint the body is 333 B with the same
  structure; with `entries(self.iter())` it is 351 B, because the Small arm then stores 4 instead of 9 words.

## Inference

- `impl Debug for L1Map<K, V> { f.debug_map().entries(self.iter().map(|(k, v)| (k, v))).finish() }` in
  base/src/l1_map, the hybrid VecDeque / `reeMap map of src/node115-base. Attributed to foundation like the other
  L1Map Debug windows (RE-001-node115-l1map-debug).

## Not established

- The real key and value types. `Key([u64; 3])` and `Signature { r: [u64; 4], s: [u64; 4], v: u64 }` only reproduce
  the 24 + 72 byte row; the fmt body does not depend on them beyond the row stride.
- Whether the existing 519/535-byte L1Map Debug windows of RE-001-node115-l1map-debug come from the same source
  form (their entries loop is inlined); not tested here.

## Files

- l1_map.rs: frozen copy of src/node115-base/src/l1_map.rs (sha256 92e1b4a9fc78..., recorded in offline.log) with
  the derived Debug removed, `#[inline]` on iter and the Debug impl above appended.
- probe.rs: takes the address of `<L1Map<Key, Signature> as Debug>::fmt`.
- static.py: prints the RELATIVE slots, FDE lengths and the 0x50ed440 operands quoted above.
- rebuild.py: the RE-010-node115-template-keyword search and register script with a rustc build
  (--edition=2024 -O, overflow checks, ThinLTO, 16 codegen units, save-temps) and the operand checks.
- variants.py: the three negative source variants.

## Reproduce

    python3 research/work-items/RE-001-node115-l1map-debug-entries/rebuild.py
    python3 research/work-items/RE-001-node115-l1map-debug-entries/rebuild.py --build work/NEW_EMPTY_DIR
    mkdir -p work/v && python3 research/work-items/RE-001-node115-l1map-debug-entries/variants.py work/v
    python3 tools/run_tests.py --only tests/test_l1map_debug_entries_115.py

The first command needs only Python; the others need rustc 1.95.0.
