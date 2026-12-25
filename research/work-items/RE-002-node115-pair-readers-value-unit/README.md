# RE-002 #11389: five pair readers over a byte sequence, third copy, equal node #115

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `023905110d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (2,109 bytes, 1,899 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x47f03b0` | 445 | five | `<serde_core::de::impls::<impl serde_core::de::Deserialize for (T0,T1)>::deserialize::TupleVisitor<T0,T1> as serde_core::de::Visitor>::visit_seq` |
| `0x47f2be0` | 411 | five | `<serde_core::de::impls::<impl serde_core::de::Deserialize for (T0,T1)>::deserialize::TupleVisitor<T0,T1> as serde_core::de::Visitor>::visit_seq` |
| `0x47f7940` | 465 | five | `<serde_core::de::impls::<impl serde_core::de::Deserialize for (T0,T1)>::deserialize::TupleVisitor<T0,T1> as serde_core::de::Visitor>::visit_seq` |
| `0x47fc260` | 401 | five | `<serde_core::de::impls::<impl serde_core::de::Deserialize for (T0,T1)>::deserialize::TupleVisitor<T0,T1> as serde_core::de::Visitor>::visit_seq` |
| `0x47fe1e0` | 387 | five | `<serde_core::de::impls::<impl serde_core::de::Deserialize for (T0,T1)>::deserialize::TupleVisitor<T0,T1> as serde_core::de::Visitor>::visit_seq` |

Builds: `five` is `harness/Cargo.toml`, target `rdb`, units as in its profile.

## What the functions are

`TupleVisitor<K, V>::visit_seq` of serde_core 1.0.229 for a two-element tuple, instantiated for `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`.
rmp-serde reaches it when a pair of a map is stored as a MessagePack `bin` value. No element of these pairs can be read from one byte, so every path
ends in `invalid type` or `invalid length`. The node has three copies of each reader; these five belong to the copy at `0x47d....`-`0x484....`.

| Node | Bytes | Pair (text the node names) | Element reader that is inlined |
|---|---|---|---|
| `0x47fe1e0` | 387 | `tuple struct Token`, `tuple struct Time` | the key's |
| `0x47f03b0` | 445 | `tuple struct BoleToken`, `struct Reserve` | the key's |
| `0x47fc260` | 401 | `tuple struct BoleToken`, `tuple struct LegMap` | the key's |
| `0x47f2be0` | 411 | `enum ReferenceOracleScalar`, `struct UnvalidatedReferenceOracleConfigChange` | the key's |
| `0x47f7940` | 465 | `tuple struct User`, `struct Vote` | the value's |

## What decides the difference from the other two copies

In the first two copies both one-element readers (`T::deserialize` from a `U8Deserializer`, 114 or 125 bytes) stay calls. In the third copy one of them is
inlined. Shown with rustc's list of codegen units and LLVM's inliner remarks for the harness (analysis runs only):

- `T::deserialize::<U8Deserializer>` ends in the cold function `de::Error::invalid_type`, so LLVM treats the whole reader as cold and inlines it only below
  a cost of 45. Before `invalid_type` is inlined into it the cost is 30 to 35, afterwards it is above the limit.
- `invalid_type` is compiled in the unit of `rmp_serde::decode`. The caller of the reader is `SeqDeserializer::next_element_seed`, in the unit of
  `serde_core::de::value`. The reader itself is in the unit of the module that defines `T`.
- So the reader is inlined exactly when `T`'s module shares a unit with `serde_core::de::value` and that unit is not the one of `rmp_serde::decode`.

It follows that in the node's crate of the third copy the modules of `Token`, `BoleToken`, `ReferenceOracleScalar` and `Vote` are in one codegen unit with
`serde_core::de::value`, and those of `Time`, `User`, `Reserve`, `LegMap` and `UnvalidatedReferenceOracleConfigChange` are not.

## Build devices

- Unit count 5 for the library crate `rd` (cargo profile override). It has nothing to do with the node's count of 16.
- Filler functions in three modules (`weight.rs`, features `w_root`, `w_exch`, `w_votes`): rustc joins the smallest units until the count is reached, so these
  modules and `rmp_serde::decode` keep units of their own and everything else, `key.rs` and `serde_core::de::value` included, is joined to the fifth.
- The four small types stand in a module of their own (`key.rs`).
- `roots.rs` selects the readers with cargo features; the remaining features and modules of the harness are not used by this build.

## Observed and inferred

Observed: bytes, sizes, call targets, the texts above. Inferred: field names and the types inside the records. The type arguments are examples that compile to
the same bytes; the unit partition of the node is a conclusion from which readers are inlined.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 10 equal body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-pair-readers-value-unit/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-pair-readers-value-unit/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
