# JSON readers of an enum with two unit variants and of the margin mode enum

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d204d54160`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,343 bytes, 1,205 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x420aa40` | 687 | main | `<json_unit_enum_reader::Leverage as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |
| `0x4220250` | 656 | main | `<json_unit_enum_reader::Pair as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x4220250 skips white space, takes a string or an object as an enum tag, and stores one byte (the variant) or an error. It is called once, from the reader of an optional value at 0x4515460. Its only difference from the registered copy 0x430a5e0 is that it returns the address of the result. 0x420aa40 is the same reader for an enum with a newtype variant around a number and a struct variant whose fields are read by 0x3fa6100 ("struct variant Leverage::Isolated with 2 elements"); it is called twice from 0x402e7c0. It differs from the registered copy 0x25d70f0 in the landing pad, which passes the address of the pending error and not its content. The panic locations (`serde_json/src/read.rs:570:9`, `de.rs:1882:17`) are those of serde_json 1.0.149 to 1.0.152.
Inferred: the enum `Leverage` and its variant names (they follow from 0x3fa6100). The variant names of `Pair` are examples: the names are used only in the called functions.
Build device: 2 codegen units, and users of the drop glue of failed reads (`retain`), as in RE-001-node115-foundation-json-enum-keys. They say nothing about the node's own calls.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 7 equal body; 6 different body; 2 static or table; 1 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_json::error::Error>` | `0x42327b0` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..error..Error$GT$17h5431d (RE-002-node115-json-io-cleanups-link) | different body: 229 bytes built, 103 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3ef32a0` | serde_json::de::Deserializer<R>::deserialize_number::h775722b36c9504d7 (RE-010-alt-trading-state-json-trackers-and-value) | same length, 119 fixed bytes differ |
| `<serde_json::de::VariantAccess<serde_json::read::StrRead> as serde_core::de::EnumAccess>::` | `0x3f7dbe0` | serde_json (1.0.154) _ZN85_$LT$serde_json..de..VariantAccess$LT$R$GT$$u20$as$u20 (RE-002-node115-serde-enum-reader-placements) | different body: 452 bytes built, 413 in the node |
| `<serde_json::de::VariantAccess<serde_json::read::StrRead> as serde_core::de::VariantAccess` | `0x3fa6100` | JSON struct reader of Leverage (RE-002-node115-elf-json-struct-readers) | different body: 3675 bytes built, 2100 in the node |
| `<serde_json::de::UnitVariantAccess<serde_json::read::StrRead> as serde_core::de::EnumAcces` | `0x3fb9990` | serde_json (1.0.154) _ZN89_$LT$serde_json..de..UnitVariantAccess$LT$R$GT$$u20$as (RE-002-node115-serde-enum-reader-placements) | different body: 344 bytes built, 295 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::error` | `0x3ef3450` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-json-unit-enum-reader/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-json-unit-enum-reader/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
