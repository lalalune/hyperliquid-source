# orderbook: JSON readers of the book record and of its order slab, and the MessagePack reader of the slab

- Component: orderbook; dependencies: none. Issues: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1242e6728e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (48,402 bytes, 45,128 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x17deff0` | 6,776 | first | `MessagePack reader of an order slab (3 fields) in a newtype, called by 0x1b68ce0: <&mut rmp_serde::Deserializer>::deserialize_newtype_struct` |
| `0x17ef280` | 6,776 | first | `MessagePack reader of an order slab (3 fields) in a newtype, called by 0x1adb670: <&mut rmp_serde::Deserializer>::deserialize_newtype_struct` |
| `0x1ecbce0` | 4,083 | first | `JSON reader of an order slab (3 fields), second market type: <&mut serde_json::de::Deserializer<StrRead>>::deserialize_struct::<Slab visitor, inlined>` |
| `0x1f18c40` | 13,342 | first | `JSON reader of a book (8 fields), first market type: <&mut serde_json::de::Deserializer<StrRead>>::deserialize_struct::<Book visitor, inlined>` |
| `0x1f4b070` | 4,083 | first | `JSON reader of an order slab (3 fields), first market type: <&mut serde_json::de::Deserializer<StrRead>>::deserialize_struct::<Slab visitor, inlined>` |
| `0x1f71600` | 13,342 | first | `JSON reader of a book (8 fields), second market type: <&mut serde_json::de::Deserializer<StrRead>>::deserialize_struct::<Book visitor, inlined>` |

Builds: `first` is `state/Cargo.toml`, units as in its profile.

## What the functions do

All six are serde code generated for order-book records, with the derived visitor inlined.

- `0x1f18c40` and `0x1f71600` read one book from JSON, one copy for each of the two market types. They accept the array form and the object form. The field table has eight names: `halfs`, `oid_to_key`, `cloid_tracker`, `bod`, `asset`, `user_states`, `last_trade_px`, `total_sz`. A repeated name is an error for all eight. An absent name is an error for seven of them; `cloid_tracker` falls back to its default, which is an empty hash map with keys from the thread-local random state (`0x29af3c0`, called at two places).
- `0x1ecbce0` (called from `0x1f71600`) and `0x1f4b070` (called from `0x1f18c40`) read the order storage of a book, `struct Slab with 3 elements`: `e` (entries), `l` and `n` (two integers). All three names are required.
- `0x17deff0` (called from `0x1b68ce0`) and `0x17ef280` (called from `0x1adb670`) read the same storage, wrapped in a newtype, from MessagePack.

## What decided the match

The two copies of each reader are the same code. They differ only in the callees for the market's own price, size and level types. Which copy belongs to which market is not known.

`0x23267e0` drops the entry vector (0x110-byte entries, tag 2 at +0 for a free slot, a vector of 8-byte items at +0x50, an optional vector of 32-byte items at +0x78). In the node:

- it still tests the capacity of the optional vector twice (once for the niche, once for zero). In our builds LLVM merges the two tests when it passes the vector's fields to the drop glue by value, which it does only while every use of that glue is a direct call;
- the four calls to it in `0x1f18c40`, `0x1f71600`, `0x1ecbce0` and `0x1f4b070` have no exception-table entry, so the callee was already known not to unwind when the readers were compiled. In our builds this is the case only when the vector drop and the raw-vector drop are in one codegen unit.

## Build devices

- The harness is the one of `RE-008-fam-a-order-decoders` (all order-book and exchange records of that packet, read from MessagePack and JSON). Its other records are the extra users of the shared helpers.
- Every crate of the harness is built with 17 codegen units. Counts 15, 16 and 18 place the raw-vector drop elsewhere.
- The feature `rows` adds a table with the addresses of two drop-glue functions (the builder record and its option) in the unit of the vector methods. The node must have some other use of these functions that is not a direct call; what it is, is not known.

## Verifier

`verify.py` differs from the common template in two rules. It stores the source paths of compiled panic locations relative to the repository. And it binds a constant by its start: the empty hash table that the default of `cloid_tracker` starts from is one 32-byte constant (node `0x6422a30`: a pointer to 16 bytes of 0xff at `0x450150`, then three zero words; the compiled constant has the same content), and the readers load it in two halves. The template binds a symbol to the place that is read, so one symbol would need two addresses. With the start as the bound address, the second half must be 16 bytes after it.

## Names

`Book`, `Slab` and the field names are strings in the node. The names of the other types, the market types and the module names are descriptive.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 95 referenced symbols: 77 equal body; 12 different body; 4 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `serde_json::de::Deserializer<R>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `fam_a_decode::spot_qty::_::<impl serde_core::de::Deserialize for fam_a_decode::spot_qty::P` | `0x269c160` | JSON nonzero price reader via PxPriv, public wrapper unresolved (RE-002-i3929-elf-price-readers) | different body: 1589 bytes built, 1598 in the node |
| `fam_a_decode::spot_qty::_::<impl serde_core::de::Deserialize for fam_a_decode::spot_qty::P` | `0x269c7a0` | JSON nonzero price reader via PxPriv, public wrapper unresolved (RE-002-i3929-elf-price-readers) | different body: 1589 bytes built, 1598 in the node |
| `fam_a_decode::spot_qty::_::<impl serde_core::de::Deserialize for fam_a_decode::spot_qty::S` | `0x269d730` | SzPriv JSON quantity reader via (RE-001-node115-l1-quantity-json) | different body: 1705 bytes built, 1544 in the node |
| `fam_a_decode::spot_qty::_::<impl serde_core::de::Deserialize for fam_a_decode::spot_qty::S` | `0x269de40` | SzPriv JSON quantity reader via (RE-001-node115-l1-quantity-json) | different body: 1705 bytes built, 1544 in the node |
| `core::ptr::drop_in_place<[fam_a_decode::book::Half<fam_a_decode::book::SpotMarket>; 2]>` | `0x1d97200` | core drop_in_place, array of two L1Map layouts with 136-byte entries (RE-001-node115-paired-level-maps) | different body: 503 bytes built, 417 in the node |
| `core::ptr::drop_in_place<[fam_a_decode::book::Half<fam_a_decode::book::SpotMarket>; 2]>` | `0x1d9b6b0` | exact copy of node115-paired-level-map-1d97200; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 503 bytes built, 417 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |
| `<fam_a_decode::L1Map<K,V> as serde_core::de::Deserialize>::deserialize` | `0x2d63b70` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2835 bytes built, 1801 in the node |
| `<fam_a_decode::L1Map<K,V> as serde_core::de::Deserialize>::deserialize` | `0x2d85190` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2835 bytes built, 1801 in the node |
| `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_tuple` | `0x1e3fc10` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-001-node115-vendored-p05-json-access) | different body: 1352 bytes built, 1207 in the node |
| `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_tuple` | `0x1e40cd0` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-001-node115-vendored-p05-json-access) | different body: 1352 bytes built, 1207 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `rmp-serde/src/decode.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-book-json-readers/state/Cargo.toml
python3 -B research/work-items/RE-006-node115-book-json-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
