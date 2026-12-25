# RE-010: node #115 reader of `Locus` from a byte sequence at 0x2fc21d0

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ad29ce1a2f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (5,094 bytes, 4,708 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2fc21d0` | 5,094 | main | `derived reader of Locus (16 elements) from a sequence of bytes: visit_seq over SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x2fc21d0` (5,094 bytes) reads the 16 elements of the first exchange state record, `struct Locus with 16 elements`, from a serde sequence whose elements are the bytes of a byte string. It is the `visit_seq` that a derived `Deserialize` makes for the record, over `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`. Its caller is the MessagePack reader `0x332c430`. In practice such input always ends in an error, but the compiled body still contains the whole record.

## Observed in the node

- Order of the elements, reader or element function, and offset in the 0xba0-byte result (tag 2 in the first word means an error):

| # | Name in the key table | Called | Offset | Bytes |
|---|---|---|---|---|
| 0 | ctx | `0x421da60` | 0x000 | 0x80 |
| 1 | cls | `0x446b470` | 0x7c0 | 0x18 |
| 2 | scl | `0x3bfd340` | 0x080 | 0x5f0 |
| 3 | ftr | `0x3c1d250` | 0x7d8 | 0x190 |
| 4 | ust | `0x47137f0` | 0x968 | 0x48 |
| 5 | chn | `0x467f840` | 0xb9a | 1 |
| 6 | pdl | `0x3b6b160` | 0xb98 | 1 |
| 7 | uaR | `0x3b6b730` | 0x9f8 | 0x20 |
| 8 | blp | `0x3b71920` | 0x670 | 0x150 |
| 9 | qus | `0x3b6c0a0` | 0xb78 | 0x18 |
| 10 | ctr | `0x3b6c150` | 0xa78 | 0x100 |
| 11 | uac | `0x3b6cdf0` | 0x9b0 | 0x48 |
| 12 | vlt | `0x3b70ef0` | 0xa18 | 0x20 |
| 13 | hcm | `0x3b6af70` | 0xb99 | 1 |
| 14 | pmu | `0x3b6f220` | 0xb90 | 8 |
| 15 | msc | `0x3b717d0` | 0xa38 | 0x40 |

- `next_element` is inlined for the first six elements and called for the other ten. The harness does the same without an attribute.
- `uaR` and `msc` have a default. The one of `msc` is all zero except an empty ring (pointer 8) and the float 0.4. Every other missing element gives `invalid_length(index)`.
- Drop calls on the error paths: element stride 0x510 for `cls`, 0xd0 for `vlt`, tree of 20-byte keys for `qus`.

## Inferred

- Rust names and types. Names of the fields come from the key table; `Locus` and `LocusMisc` come from strings. The nested records are stand-ins (below).
- **One call after the last element.** With the 16 fields alone the harness had the right length, but 88 bytes of the `msc` default used other registers and stack slots; this is also the difference that RE-008-fam-a-order-decoders reports for this address. The pass output of LLVM shows why: rustc merges the last field with the matched value, so the values are created in ascending field order, while the node has them in descending order. The node order appears when something between the last element and the result can still unwind as far as rustc knows, and LLVM removes it later. The harness has a zero-sized skipped field whose default is such a call. The original cause (a skipped marker field, for example) is not known.

## Build devices

- Stand-in types: `ctx`, `cls` rows, `scl`, `ftr`, `blp`, `ctr` and the rows of `ust`, `uaR`, `uac`, `vlt` have the size, alignment, unused values (niche) and drop shape that the node shows, and filler words instead of their real fields. Their readers and drops stay calls. The compared body never looks inside them.
- The zero-sized field described above.
- 8 codegen units (10, 12 and 20 give the same body, 16 does not).

## Open

The four large readers of the same record (`0x1f7e100`, `0x4112920` for JSON, `0x1ac8460`, `0x49abeb0`, `0x332c430` for MessagePack) are not equal yet and not claimed here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 32 referenced symbols: 22 equal body; 7 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<serde_core::de::value::SeqDeserializer<core::iter::adapters::copied::Copied<core::slice::` | `0x3b6b160` | serde_core (1.0.229) _ZN97_$LT$serde_core..de..value..SeqDeserializer$LT$I$C$E$G (RE-002-node115-rmp-serde-json-monomorph-census) | different body: 237 bytes built, 143 in the node |
| `<alloc::collections::btree::map::BTreeMap<re_010_node115_locus_readers::base::User, alloc:` | `0x3935f50` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-collections-peer-relocations) | different body: 845 bytes built, 139 in the node |
| `<re_010_node115_locus_readers::locus::SpotClearinghouse as core::ops::drop::Drop>::drop` | `0x30306c0` | core drop_in_place SpotClearinghouse (RE-007-risk-spot-clearinghouse-dispatch) | different body: 5 bytes built, 1642 in the node |
| `<re_010_node115_locus_readers::locus::FeeTracker as core::ops::drop::Drop>::drop` | `0x3029470` | exact copy of node115-fees-tracker-drop-3f3c160; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 5 bytes built, 1491 in the node |
| `<re_010_node115_locus_readers::locus::BolePool as core::ops::drop::Drop>::drop` | `0x3026f50` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 5 bytes built, 619 in the node |
| `<re_010_node115_locus_readers::locus::ClsItem as core::ops::drop::Drop>::drop` | `0x3d93110` | core clearinghouse row drop with inline metadata and three opaque children (RE-001-node115-clearinghouse-vector) | different body: 5 bytes built, 982 in the node |
| `<rmp_serde::decode::Error as serde_core::de::Error>::invalid_length` | `0x2f7fe90` | serde_core (1.0.229) _ZN10serde_core2de5Error14invalid_length17ha8567e1385db0611 (RE-002-i3929-vendor-peer-relocations) | different body: 82 bytes built, 93 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-locus-byte-visitor/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-locus-byte-visitor/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
