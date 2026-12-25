# RE-007 #11389 #3929: functions of node #115 from the dex-registry-identity-batch-8 harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `662aa6af78`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,113 bytes, 3,873 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x412e100` | 1,371 | dex_codec115-u2 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serialize` |
| `0x415b930` | 1,371 | dex_codec115-u2 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serialize` |
| `0x4181260` | 1,371 | dex_codec115-u2 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serialize` |

Builds: `dex_codec115-u2` is [RE-007-node115-dex-registry-identity-batch-8](../RE-007-node115-dex-registry-identity-batch-8/) `harness/Cargo.toml`, target `dex_codec115`, 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 8 different body; 4 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50270` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h42b4935287cec36eE (RE-002-node115-rmp-encode-link) | different body: 589 bytes built, 713 in the node |
| `rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50670` | nothing | different body: 1780 bytes built, 2216 in the node |
| `rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | nothing | different body: 1780 bytes built, 626 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | nothing | different body: 373 bytes built, 626 in the node |
| `<(&u64, &i64) as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializ` | `0x41c02e0` | serde_core generic over layout stand-in types (_ZN10serde_core3ser5impls72_$LT$i (RE-002-i3929-rmp-address-pair-seq) | different body: 525 bytes built, 536 in the node |
| `<(&u64, &i64) as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializ` | `0x41c4bc0` | serde_core 1.0.229 _ZN10serde_core3ser5impls72_$LT$impl$u20$serde_core..ser..Ser (RE-002-node115-vendored-p20-rmp-containers) | different body: 525 bytes built, 548 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41d3f60` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 478 bytes built, 489 in the node |
| `<rmp_serde::encode::MaybeUnknownLengthCompound<&mut rmp_serde::encode::FallibleWriter, rmp` | `0x41acea0` | rmp-serde (1.3.0) _ZN108_$LT$rmp_serde..encode..MaybeUnknownLengthCompound$LT$W$ (RE-002-node115-thinlto-external-slots-link) | different body: 425 bytes built, 446 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-dex-registry-identity-batch-8/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-8-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
