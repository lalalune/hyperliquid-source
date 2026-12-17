# RE-005 · SerializeMap::serialize_entry for u64/u32 newtypes (serde_json PrettyFormatter)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

### Result

Two 251-byte #115 functions match a rustc 1.95.0 candidate outside relocation fields (from `offline.log`):

| #115 extent | Bytes | Raw-equal | Relocation bytes | Equal outside relocations | CFI | LSDA |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x506b0f0..0x506b1eb` | 251 | 222 | 32 | 219/219 | 13 rows equal | none |
| `0x5086250..0x508634b` | 251 | 223 | 32 | 219/219 | 13 rows equal | none |

The function is `<serde_json::ser::Compound<&mut Vec<u8>, PrettyFormatter> as SerializeMap>::serialize_entry::<str, N>`,
where `N` is a `#[derive(Serialize)] struct N(u64)` newtype (the derive calls `serialize_newtype_struct`, and
serde_json ignores the name). It calls the out-of-line pretty `serialize_key` (0x510d230), writes `": "`, formats
the u64 with itoa and sets `has_value`. The callers are 51 call sites in pretty-JSON writers; of the first 40 distinct
caller functions, 26 are registered action-wire functions. The newtype name in #115 is unknown; serde_json emits the same code for every `u64` newtype.

0x5086250 is the same method with a 32-bit value: `mov edi, dword ptr [rbx]` and a call to the itoa u32 write
(0x50fbec0). It is loaded right after the `": "` store, before the writer reload. In scratch builds, a
`#[serde(transparent)] struct T32(u32)`, a `Cell<u32>` and an `AtomicU32` field all give these exact bytes, and a
derived (non-transparent) u32 newtype gives the 0x506b0f0 order. The candidate uses the transparent newtype; the
real #115 value type is not determined by the bytes. It has 6 call sites (1 in a registered action-wire function,
2 in assets functions, 3 unregistered).

It is serde/serde_json/itoa library code, so it is registered as `foundation` / `vendored-crates`, not first-party.
Windows: `node115-aw-pretty-newtype-entry-506b0f0` and `node115-aw-pretty-newtype-entry-5086250` in `research/byte-windows/dep-vendored-crates-06.json`
(both newly registered; `tools/byte_window_overlaps.py` printed nothing after registration).

### Relocation destinations (from `offline.log`)

- itoa write for u64 (0x4dfe400) and for u32 (0x50fbec0): the candidate callees `<u64/u32 as itoa::private::Sealed>::write`
  (322 B, 321 B) equal the target bytes there outside relocations (registered windows `node115-re008-bundle-4dfe400`,
  `node115-json-bytes-number-50fbec0`).
- The `unreachable` message (40 B) and its panic Location (serde_json/src/ser.rs line 664 column 42) are equal;
  #115 uses its `z_vendor/serde_json` path where the candidate uses the cargo registry path.
- memcpy (GLOB_DAT) and `core::panicking::panic` (body equal) GOT slots.
- Not body-proven: `serialize_key` 0x510d230 (candidate 515 B, target 520 B, registered window
  `node115-w5-thinlto-vendored-crates-510d230`) and `do_reserve_and_handle` 0x5963a10 (candidate 127 B, target
  142 B, registered window `node115-coll-w12-5963a10`). Those relocation fields are masked.

### Observations behind the candidate

- #115 links itoa 1.0.11 (see `node115-re008-bundle-4dfe400`). itoa 1.0.19 replaces `write` with
  `Unsigned::fmt`, which returns an offset; with it the closest candidate instance was 275 B. The candidate pins itoa 1.0.11.
- A plain `u64` field gives the same 258 B shape with the value load hoisted above the `": "` write (the `&u64`
  argument is `noalias`). With the newtype, the value is loaded after the writer reload, as in #115.
- `Cell<u64>` and `AtomicU64` fields give 252 B (load after the store, but other register assignment). These are
  negative controls from scratch builds and are not part of `offline.log`.
- The candidate is the RE-005-node115-tagged-serializer-struct stand-in crate plus the itoa pin and one `Nonce`
  field (plus one `T32` field for 0x5086250). A minimal crate with two pretty structs inlines `serialize_key` and does not reproduce the function.

### Not credited

- 0x5095a00 (251 B) is instruction-identical except that it calls another copy of the itoa u64 write (0x595a3b0).
  Rule (h) needs equal call destinations, so it is not registered from this source.

### Replay

```
python3 research/work-items/RE-005-node115-pretty-newtype-entry/check.py --write   # needs cargo +1.95.0 and fetched crates
python3 research/work-items/RE-005-node115-pretty-newtype-entry/register.py
python3 tests/test_action_wire_pretty_newtype_entry_115.py                          # compiler-free
```
