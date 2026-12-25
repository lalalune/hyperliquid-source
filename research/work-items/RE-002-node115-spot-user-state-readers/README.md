# RE-002 #11389 #3916: readers of the spot clearinghouse user state equal node #115

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3ad27e768e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (15,047 bytes, 14,233 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x183efe0` | 1,095 | eight | `<rd::book::_::<impl serde_core::de::Deserialize for rd::book::SpotUserState>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` |
| `0x19d31c0` | 6,976 | eight | `rmp_serde::decode::Deserializer<R,C>::any_inner` |
| `0x497abe0` | 6,976 | eight | `rmp_serde::decode::Deserializer<R,C>::any_inner` |

Builds: `eight` is `harness/Cargo.toml`, target `rdb`, units as in its profile.

## What the functions do

They read one `UserState` of the spot clearinghouse from MessagePack. The record has three fields, all optional on the wire: `b`, balances by token;
`D`, traded volume by date; `S`, scaled and raw volume.

| Node | Bytes | Function |
|---|---|---|
| `0x19d31c0`, `0x497abe0` | 6,976 | `rmp_serde::decode::Deserializer::any_inner` for the derived visitor: the record as a map or as a sequence (first and third copy) |
| `0x183efe0` | 1,095 | the derived `visit_seq` for a record stored as a byte sequence (first copy) |

The second copy of the large reader, `0x3208ad0` (7,692 bytes), was matched before by RE-008-alt-exchange-book-rmp. The copies differ in one drop: here
the drop of the date map is the complete 849-byte function `0x2470e10`, in the second copy it is a short function that calls `IntoIter::dying_next`.
That happens when nothing else in the crate walks the map by value, so this harness walks only the balance map (`s_walkbal`).

The packet replaces two rows that were registered as unequal near misses (RE-008-alt-state-type-decoders).

## Build devices

- The types are in a library crate below the program, as in the node: `any_num` is never inlined, so it is shared and called through the GOT. The same
  source in one program crate gives a body that is two bytes shorter (two direct calls).
- Unit count 8 for the library crate, found by `hlm`-style search over optional users and unit counts.
- Optional users, switched by cargo features: `s_opt` and `s_vlmopt` read the record and the volume map behind an `Option`, `s_walkbal` iterates a balance
  map by value. They only change what rustc and LLVM inline and say nothing about the node's own calls.
- The other features and modules of the harness are not used by this build.

## Observed and inferred

Observed: bytes, field letters, sizes, call targets, panic locations. Inferred: the names of the fields' types. The type arguments of the library functions
are examples that compile to the same bytes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 52 referenced symbols: 49 equal body; 1 static or table; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rd::book::_::<impl serde_core::de::Deserialize for rd::book::SpotUserState>::deserialize:` | `0x4816a20` | serde_core copied-byte visitor, spot user daily and scaled volumes (RE-004-fees-byte-state) | different body: 1095 bytes built, 1094 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`, `serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-spot-user-state-readers/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-spot-user-state-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
