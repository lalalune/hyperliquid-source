# RE-002 #11389 #3919: the MessagePack reader of the borrow and lend reserve equals node #115 (three copies)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1919306d09`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (20,472 bytes, 19,123 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1c3f8c0` | 6,824 | two | `rmp_serde::decode::Deserializer<R,C>::any_inner` |
| `0x326d210` | 6,824 | two | `rmp_serde::decode::Deserializer<R,C>::any_inner` |
| `0x4b7c150` | 6,824 | two | `rmp_serde::decode::Deserializer<R,C>::any_inner` |

Builds: `two` is `harness/Cargo.toml`, target `rdb`, units as in its profile.

## What the function does

`rmp_serde::decode::Deserializer::any_inner` for the derived visitor of `struct Reserve with 10 elements` (text in the node). It reads one reserve as a map or as
a sequence. The node has three copies, `0x1c3f8c0`, `0x326d210` and `0x4b7c150`, with 6,824 bytes each. It is called for the pairs (token, reserve) of a
map and from the map's own visitor.

| Key | Read by | Missing |
|---|---|---|
| `T` | reader of `Time` (`0x269ee20`, 17 bytes) | default |
| `t`, `P`, `pc` | one amount reader (`0x17e0a70`) | default |
| `M`, `m` | `Option` of a newtype around a nonzero price or amount (`0x22aca20`, 226 bytes) | default |
| `l` | two legs, a newtype around another newtype (`0x17e6120`, 3,433 bytes) | error |
| `y` | rate curve (`0x1910830`) | error |
| `o` | price reader (`0x17d3d90`) | error |
| `v` | `Option` of a newtype around a number (`0x22ab7b0`, 234 bytes) | none |

Addresses are those of the first copy.

## What earlier models had wrong

The record of the older harnesses gave 6,930 bytes in a small build and 6,949 with the whole type set, and 25 builds with other unit counts and extra users came no
closer. That pointed to the types, not to the inlining. The calls of
the node showed the differences: `M` and `m` are options of a newtype, not of a plain nonzero integer (226 against 214 bytes for the reader), `v` is an option of a
newtype (234 against 230), the legs are a newtype around another newtype (3,433 against 3,701; found before by RE-008-node115-container-instances), and `y` and `v`
have no default.

## Build devices

- Unit count 2 for the library crate `rd` (cargo profile override).
- One extra reader (`v_innerpair`: a pair of the inner time type). Without it LLVM inlines the 17-byte reader of `Time`, which the node calls; the same call appears
  when the whole type set of the harness is compiled. It says nothing about the node's own calls.
- The other features and modules of the harness are not used by this build.

## Observed and inferred

Observed: bytes, key letters, the order of the fields, sizes and addresses of the readers, which fields have a default. Inferred: every type and field name except
`Reserve`. The type arguments are examples that compile to the same bytes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 83 referenced symbols: 77 equal body; 3 different body; 1 static or table; 1 same length; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rd::exch::_::<impl serde_core::de::Deserialize for rd::exch::Reserve>::deserialize::__Vis` | `0x180bc90` | <<family_b::exch::Reserve as serde_core::de::Deserialize>::deserialize::__Visito (RE-010-i3919-exchange-reader-links) | different body: 1997 bytes built, 1340 in the node |
| `<rd::exch::_::<impl serde_core::de::Deserialize for rd::exch::Reserve>::deserialize::__Vis` | `0x2f90a40` | <<family_b::exch::Reserve as serde_core::de::Deserialize>::deserialize::__Visito (RE-010-i3919-exchange-reader-links) | different body: 1997 bytes built, 1340 in the node |
| `<rd::exch::_::<impl serde_core::de::Deserialize for rd::exch::Reserve>::deserialize::__Vis` | `0x47e3440` | <<family_b::exch::Reserve as serde_core::de::Deserialize>::deserialize::__Visito (RE-010-i3919-exchange-reader-links) | different body: 1997 bytes built, 1340 in the node |
| `core::ptr::drop_in_place<rmp_serde::decode::Error>` | `0x30273d0` | rmp-serde 1.3.0 _ZN4core3ptr45drop_in_place$LT$rmp_serde..decode..Error$GT$17h32 (RE-002-node115-rmp-cleanup-link) | same length, 2 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-reserve-reader/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-reserve-reader/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
