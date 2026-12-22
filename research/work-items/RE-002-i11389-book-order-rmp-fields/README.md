# RE-002 (11389): rmp-serde field writers of the order-book resting order (keys t, c, o)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

Nine complete `.eh_frame` `.text` FDEs, **1,942 B (1,838 B raw-equal)**, match three
`<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field` bodies built from unmodified
rmp-serde 1.3.0 / rmp 0.8.14 / serde 1.0.229 in every byte outside 4-byte relocation fields. The relocation
fields stay masked; none were filled from the target. Six windows (1,344 B) are newly registered here (ids
`node115-i11389-bookorder-field-<start>`, shard `research/byte-windows/vendored-p18-book-order-rmp-fields.json`).
The other three, 0x44f83e0, 0x44fa140 and 0x520c9e0, were already registered by the packets
RE-001-i3929-tif-option-field and RE-001-i3929-short-field-pair before this packet landed, so this packet
only confirms them and takes no credit for them. The six registered windows carry `dependency: vendored-crates,
dependency_identity: vendored-crates:rmp-serde`: they are upstream generic code instantiated for
first-party types, not first-party credit.

| key | value | body | node 115 windows (caller) | component |
| --- | --- | ---: | --- | --- |
| `t` | `Option<Tif>` | 264 B | 0x44f83e0 (0x4499dff) | orderbook |
| `c` | order core | 167 B | 0x44fa140 (0x4499e1b), 0x520c9e0 (0x5194a16) | orderbook |
| `o` | `u64` | 224 B | 0x44f69e0 (0x4499e36), 0x520cc50 (0x5194a31), 0x260e390 (0x25dbfd1) | orderbook |
| `o` | `u64` | 224 B | 0x2ce87b0 (0x2bbe706), 0x37bcc50 (0x369e436), 0x5aafa90 (0x5a09896) | exchange |

The test checks that each listed caller site is a direct call to its window. The census compared the three bodies with
every uncompared node 115 FDE of the same length; these nine matched, nothing else did. The `t` writer
tail-calls the derived `Tif` serializer, and our harness `Tif` body equals the function node 115 calls there
(0x4497590, registered by another packet). The `write_uint` and order-core callees differ in length from
ours and are not compared (`census.json`, `calls`).

## Observations

- The caller 0x4499aa0 (1,537 B) writes the inline msgpack keys p n i r O u and calls the writers for
  P, t, c and o. Its twin 0x5194630 (1,714 B) also writes t inline (calling the Tif serializer 0x5192420
  directly), and 0x25dbb90 (1,821 B) also writes t and c inline. The map length is
  `4 + p.is_some() + n.is_some() + i + (r != 0) + (O != 0) + P.is_some()`, so p n i r O P are
  `skip_serializing_if` fields. The field offsets (p 0x0, n 0x10, core 0x20, P 0xd8, r 0xe0, O 0xe8,
  o 0xf0, u 0xf8, i 0x10c, t 0x10d) are those of the reader structure `BookOrder` in
  `research/work-items/RE-001-node115-state-json-readers/harness/l/src/book.rs` (keys p n i r O P u t c o).
  `u` is written through impl-serde `to_hex_raw` (GOT slot 0x64e4d08 -> 0x2eabb50) into a 42-byte
  buffer: a 20-byte address.
- The other three callers (0x2bbe3a0, 0x369e0d0, 0x5a09530, 1,473 B each) write the inline keys T t P pc
  l y and then call the `o` writer: the key list of the borrow-lend `Reserve` structure
  (`...p08-book-drop/harness/l/src/exch.rs`, `o = oracle_px`). Same code, other type.
- In our build the order core is a stand-in (`[u64; 20], Option<u64>, u32, bool`, 184 bytes) whose
  `Option<u64>` gives it a niche larger than `Option<PriorityRate>`, so rustc places it before P as
  node 115 does. Without it the parent layout differs (P at 0x20).

## Build settings that decide the bytes (logged)

- `rmp_serde::to_vec_named`. With `Serializer::new(Vec::new()).with_struct_map()` the writers come out
  158/218/259 B: the Vec capacity and pointer are reloaded after each byte store.
- codegen-units 8 in the harness. The default unit count gives the same sizes; 2 units keep the key
  write as a `rmp::encode::str::write_str` call (control in `offline.log`). Build devices for this
  one-crate harness, not claims about node 115.
- Earlier runs of this worker built scratch harnesses with the box default rustc 1.97.1; this packet
  pins 1.95.0 (`cargo +1.95.0`, logged).

## Not matched (unknowns)

- The P writer 0x44fc950 and its twin 0x520c580 (322 B each, Option<u32> value: edx tag, ecx value).
  Our parent inlines it. The parent itself is not matched (376 vs 414 instructions): node 115 also calls
  `rmp::Marker::to_u8` (0x3d52310) for the `i = true` marker where our build folds it.
- Which code calls the three parents (two callers each in node 115), and the real order-core type.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-i11389-book-order-rmp-fields
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/bo" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_i11389_book_order_rmp_fields_115.py
```

`offline.log` holds the commands and outputs behind every number above, including the controls
(produced by the commands it lists). Upstream crates keep their licenses (`licenses.json`); the harness and
scripts are MIT.
