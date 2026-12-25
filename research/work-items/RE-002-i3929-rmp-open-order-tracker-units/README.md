# RE-002 #11389 #3929: functions of node #115 from the i3929-rmp-open-order-tracker harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `36f5fa09e4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,386 bytes, 1,311 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x527fcf0` | 1,386 | hx-u4 | `<&mut rmp_serde::encode::Serializer<W,C> as serde_core::ser::Serializer>::collect_seq` |

Builds: `hx-u4` is [RE-002-i3929-rmp-open-order-tracker](../RE-002-i3929-rmp-open-order-tracker/) `harness/Cargo.toml`, target `hx`, its own crates at 4 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 8 equal body; 3 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::raw_vec::RawVecInner<A>::reserve::do_reserve_and_handle` | `0x5963a10` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<rmp_serde::encode::Tuple<W,C> as serde_core::ser::SerializeTuple>::serialize_element` | `0x531fe80` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 393 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<W,C> as serde_core::ser::SerializeTuple>::end` | `0x5324f50` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i3929-rmp-open-order-tracker/harness/Cargo.toml
python3 -B research/work-items/RE-002-i3929-rmp-open-order-tracker-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
