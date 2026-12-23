# RE-005 #11389 #3929: functions of node #115 from the vote-msgpack-serializers harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `6a0a89e5bf`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (8,934 bytes, 8,346 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2600bc0` | 3,625 | vote_msgpack-u3 | `<serde::private::ser::content::Content as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode` |
| `0x2603bd0` | 1,237 | vote_msgpack-u3 | `<serde::private::ser::content::Content as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode` |
| `0x26063d0` | 2,847 | vote_msgpack-u3 | `<serde::private::ser::content::Content as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode` |
| `0x2611850` | 614 | vote_msgpack-u3 | `<serde::private::ser::TaggedSerializer<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>, rmp_serde:` |
| `0x26125a0` | 611 | vote_msgpack-u3 | `<serde::private::ser::TaggedSerializer<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>, rmp_serde:` |

Builds: `vote_msgpack-u3` is [RE-005-node115-vote-msgpack-serializers](../RE-005-node115-vote-msgpack-serializers/) `json/Cargo.toml`, target `vote_msgpack`, 3 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 42 referenced symbols: 29 equal body; 6 different body; 2 same length; 2 static or table; 2 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serd` | `0x2296410` | serde/rmp-serde generic instance, caller not established (_ZN89_$LT$rmp_serde..e (RE-010-alt-action-serializers) | same length, 1 fixed bytes differ |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x2295ee0` | serde/rmp-serde generic instance, caller not established (_ZN89_$LT$rmp_serde..e (RE-010-alt-action-serializers) | same length, 1 fixed bytes differ |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>, rmp_serde::config::StructMapConfi` | `0x2239bb0` | serde/rmp-serde generic instance, caller not established (_ZN102_$LT$$RF$mut$u20 (RE-010-alt-action-serializers) | different body: 1211 bytes built, 1215 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x22252f0` | serde/rmp-serde generic instance, caller not established (_ZN102_$LT$$RF$mut$u20 (RE-010-alt-action-serializers) | different body: 1487 bytes built, 1558 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x22997f0` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 458 bytes built, 489 in the node |
| `<rmp_serde::encode::MaybeUnknownLengthCompound<alloc::vec::Vec<u8>, rmp_serde::config::Str` | `0x227cda0` | rmp-serde (1.3.0) _ZN108_$LT$rmp_serde..encode..MaybeUnknownLengthCompound$LT$W$ (RE-002-node115-rmp-serde-json-monomorph-census) | different body: 284 bytes built, 291 in the node |
| `<rmp_serde::encode::MaybeUnknownLengthCompound<&mut rmp_serde::encode::FallibleWriter, rmp` | `0x227ced0` | rmp-serde (1.3.0) _ZN108_$LT$rmp_serde..encode..MaybeUnknownLengthCompound$LT$W$ (RE-002-node115-thinlto-external-slots-link) | different body: 399 bytes built, 438 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-vote-msgpack-serializers/json/Cargo.toml
python3 -B research/work-items/RE-005-node115-vote-msgpack-serializers-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
