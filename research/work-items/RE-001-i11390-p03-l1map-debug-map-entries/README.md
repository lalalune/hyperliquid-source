# RE-001-i11390-p03-l1map-debug-map-entries: DebugMap::entries over the L1Map iterator, 5 windows match outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

Five windows of shape 6270d9dd57, 474 bytes each, 2,370 bytes, 2,184 raw-equal, newly registered in
`dep-rust-core-p03.json` (component foundation, dependency rust-core):

| Window | Raw-equal | Caller (337-byte L1Map Debug fmt) | btree next | value fmt |
|---|---:|---|---|---|
| `0x25f7da0` | 436 | `0x2d49a20` | `0x238a120` | `0x2d48580` |
| `0x25f7f80` | 436 | `0x2e36800` (registered, RE-001-node115-l1map-debug-entries) | `0x238a120` | `0x2d48580` |
| `0x50ed440` | 437 | `0x4e03d60` (registered, same packet) | `0x513b200` | `0x53d4eb0` |
| `0x50ed620` | 437 | `0x4d99510` | `0x513b200` | `0x53d4eb0` |
| `0x50ed800` | 438 | `0x4d9aa20` | `0x513b200` | `0x53d4eb0` |

Each is a complete #115 `.eh_frame` FDE equal to the rebuilt
`<core::fmt::builders::DebugMap>::entries::<&K, &V, Map<l1_map::Iter<K, V>, closure>>` outside the 4-byte relocation
fields. `packet.py --verify` decodes every field from #115, checks its destination and rejects 2,170 one-bit changes
outside the fields; a clean rebuild gives the same bodies. Per window: the key vtable (32 bytes), the PadAdapter
vtable, two strings and the panic Location are equal to the rebuilt data; the GOT slots hold `DebugMap::key`
(`0x167e270`) and `panic_fmt` (`0x1680e80`), both equal to the rebuilt functions; the value formatter
`<&Signature as Debug>::fmt` rebuilds equal to `0x2d48580` / `0x53d4eb0` (already registered). The one remaining
callee, `<btree::map::Iter<K, V> as Iterator>::next` (`0x238a120` / `0x513b200`, already registered by another
packet), rebuilds 539 bytes here against 538 in #115 with these layout representatives; it is recorded, not claimed.

## Observed, inferred, open

Observed: the bodies take the 9-word L1Map iterator by pointer, test tag 2 (ring: two slices of 96-byte rows, key
at +0 and value at +0x18) and otherwise call btree `next` out of line; the key goes through `DebugMap::key` and the
value part of `DebugMap::value` is inlined around calls to `<&V as Debug>::fmt`.

Inferred: `l1_map::Iter::next` has no inline hint in the node source. With the hint (the frozen copy in
RE-001-node115-l1map-debug-entries) the iterator step is a local copy in the `entries` unit, btree `next` becomes a
first-level import and is inlined (927 bytes, control in `offline.log`). Without it, `Iter::next` lives in the
l1_map unit, is imported into `entries`, and btree `next` stays out of line as a second-level callee when its own
unit also holds `LazyLeafRange::init_front` (codegen-units 6 in this harness; 16 and 5 units give 927 bytes and
3 units 386 bytes). The unit count is a build condition of the harness, found with the codegen-unit simulator of
RE-012-node115-tcp-write-polls; it is not a claim about the node crate graph. `Key([u64; 3])` and
`Signature { r: [u64; 4], s: [u64; 4], v: u64 }` are the layout representatives of RE-001-node115-l1map-debug-entries;
the five copies have different key types (different key vtables) that this body does not depend on.

Open: the real key and value types of the three unregistered callers.

## Build

Rust 1.95.0, edition 2024, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `-Csave-temps`,
`codegen-units = 6`, std only. `harness/src/l1_map.rs` is the frozen copy above without the inline hint on
`Iter::next` (diff and digests in `offline.log`). The harness is compiled, never run.

```
sh research/work-items/RE-001-i11390-p03-l1map-debug-map-entries/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_l1map_debug_map_entries_115.py
```
