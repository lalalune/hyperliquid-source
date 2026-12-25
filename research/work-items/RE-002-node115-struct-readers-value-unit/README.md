# RE-002 #3908 #3906: three derived readers over a byte sequence, third copy, equal node #115

- Component: assets, foundation; dependencies: none. Issues: #3908, #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `36f5fa09e4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,013 bytes, 3,670 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x47dad40` | 1,735 | meta | `<rd::trackers::_::<impl serde_core::de::Deserialize for rd::trackers::PerpMeta>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` |
| `0x47e2390` | 965 | gas | `<rd::small::_::<impl serde_core::de::Deserialize for rd::small::GasAuction>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` |
| `0x480bee0` | 1,313 | locus | `<rd::locus::_::<impl serde_core::de::Deserialize for rd::locus::LocusUserState>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` |

Builds: `gas` is `harness/Cargo.toml`, target `rdb`, units as in its profile; `meta` is `harness/Cargo.toml`, target `rdb`, units as in its profile; `locus` is `harness/Cargo.toml`, target `rdb`, units as in its profile.

## What the functions are

Derived `visit_seq` of three records for `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`: rmp-serde uses it when a record is stored
as a MessagePack `bin` value. The fields are read in the declared order, one byte each.

| Node | Bytes | Record | Element readers that are inlined | Element readers that stay calls |
|---|---|---|---|---|
| `0x47e2390` | 965 | gas auction: bucket guard, start gas, end gas, token, ratio, minimum gas | `Token` | `BucketGuard`, `Wei` (twice), `Option` |
| `0x47dad40` | 1735 | perp metadata: universe, dex index, margin tables, collateral token, its name | `Pdi`, `Token`, `TokenName` | the list and the map |
| `0x480bee0` | 1313 | per-user locus state with ten fields, each with a default | `Nonce` | `UsdcRoughNtli` (twice), `Time`, numbers, flags |

The names `Token`, `BucketGuard`, `Wei`, `Pdi`, `TokenName`, `Nonce`, `UsdcRoughNtli` and `Time` are texts in the node, reached from the vtable that each
reader passes to `invalid_type`.

## What decides the difference from the other two copies

The rule of [RE-002-node115-pair-readers-value-unit](../RE-002-node115-pair-readers-value-unit/): a one-element reader is inlined exactly when the module of its
type shares a codegen unit with `serde_core::de::value` and that unit is not the one of `rmp_serde::decode`. These three functions agree with it: `Token` and
`Nonce`, which that packet or this one places beside the value module, are inlined in every reader of the third copy seen so far, and `Time`, `Wei` and
`BucketGuard` never are.

## Build devices

- Unit counts of the library crate `rd` (cargo profile override), one per function, found by a search over unit counts and optional readers.
- Filler functions (`weight.rs`) in the modules whose readers must stay calls (features `w_...`), a module of their own for the small types (`key.rs`), and
  readers of other pairs (features `p...`) that only move the unit partition.
- Other features and modules of the harness are not used by these builds.

## Observed and inferred

Observed: bytes, sizes, call targets, field letters and the texts above. Inferred: record and field names that are not among these texts, and the unit
partition of the node, which is a conclusion from what is inlined.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 28 referenced symbols: 24 equal body; 1 static or table; 1 same length; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::vec_deque::VecDeque<T,A> as core::ops::drop::Drop>::drop` | `0x585c480` | alloc (rustc-1.95.0-sysroot) VecDeque::drop for a row layout read from the node  (RE-002-node115-alloc-p03-unit-splits) | same length, 2 fixed bytes differ |
| `<serde_core::de::value::SeqDeserializer<I,E> as serde_core::de::SeqAccess>::next_element_s` | `0x4e17a80` | serde/rmp-serde/serde_json generic instance, caller not established (_ZN97_$LT$s (RE-010-alt-action-deserializers) | different body: 143 bytes built, 237 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-struct-readers-value-unit/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-struct-readers-value-unit/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
