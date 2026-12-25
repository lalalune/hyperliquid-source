# MessagePack reader of a two-variant enum (32-byte hash or no data), 0x3669cd0 and 0x535b1f0

- Component: action-wire; dependencies: none. Issues: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `69fb056e01`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,016 bytes, 992 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3669cd0` | 508 | main-u4 | `<<hash_or_unit_reader::HashOrUnit as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_enum::<rmp_serde::decode:` |
| `0x535b1f0` | 508 | main-u4 | `<<hash_or_unit_reader::HashOrUnit as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_enum::<rmp_serde::decode:` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units.

The derived `Visitor::visit_enum` of an enum with two variants, for `rmp_serde::Deserializer<ReadRefReader<[u8]>>`, in two crates.

Observed in the node code (both copies are the same instructions):

- The variant identifier is read by `any_inner` (0x3140e50 and 0x4bdbcc0); identifier 1 takes the variant without data, the other one the variant with a payload.
- The variant without data reads one marker byte: 0xc0 (nil) gives the value, end of input gives the I/O error "failed to fill whole buffer", every other marker a type mismatch.
- The payload is a zeroed 32-byte buffer handed to a second `any_inner` (0x32e36c0 and 0x4981a70) as (0, pointer, 32). This is the argument of `impl_serde::serialize::deserialize_check_len` with `ExpectedLen::Exact(&mut [u8; 32])` (the leading 0 is the null-pointer niche that marks `Exact`; `Between(0, ..)` would be stored as pointer, 32, 0), so the payload is a 32-byte hash of the `fixed-hash`/`primitive-types` family (H256), not a uint.
- The result has the error flag at +0, the variant at +1 and the hash at +2.
- The callers of the caller are readers of unique sorted rows (0x31942c0, 0x49fe300).

Inferred: the names `HashOrUnit`, `Hash` and `Unit` are ours. The binary shows no name of the enum in these functions. The owner action-wire follows the module list, not a source path.

Build facts: rmp 0.8.14 is needed (the marker tests of rmp 0.8.15 compile to another order, 498 bytes). Equal at 3 to 16 units, not at 1 and 2. The other `from_slice` calls in `main` only give the shared helpers more than one user (build device).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 4 referenced symbols: 4 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<imp` | `0x32e36c0` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17he6 (RE-002-i3929-vendor-peer-relocations) | different body: 2077 bytes built, 2078 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<imp` | `0x4981a70` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17he6 (RE-002-i3929-vendor-peer-relocations) | different body: 2077 bytes built, 2078 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<ha` | `0x3140e50` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17hb9 (RE-002-node115-rmp-cleanup-link) | different body: 1768 bytes built, 1769 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<ha` | `0x4bdbcc0` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17hb9 (RE-002-node115-rmp-inner-fields) | different body: 1768 bytes built, 1769 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-hash-or-unit-rmp-reader/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-hash-or-unit-rmp-reader/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
