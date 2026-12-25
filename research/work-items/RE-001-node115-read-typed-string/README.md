# File reader base::fu::read_typed for a string

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `171899f1a9`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (862 bytes, 776 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1503d50` | 862 | main | `base::fu::read_typed::<alloc::string::String>` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x1503d50 expands a leading `~/`, rejects a missing file, reads `.rmp` files with rmp-serde and all other files with serde_json. It differs from the registered copies 0x1503670 and 0x15039e0 in one call only: the MessagePack reader 0x14b1f30 is called with the flag for byte values set and without a newtype name, as rmp-serde does for a plain string. Its one caller is 0x1562670.
Inferred: the target type `String`. The function and crate names come from RE-009-node115-file-utils, whose crate `base` this harness uses unchanged; only the type argument is new.
Build device: 256 codegen units, as in that packet.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 7 equal body; 5 different body; 4 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<ser` | `0x14b1f30` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17h40 (RE-002-node115-rmp-inner-fields) | different body: 1868 bytes built, 1860 in the node |
| `serde_json::de::from_trait::<serde_json::read::StrRead, alloc::string::String>` | `0x1575240` | serde_json (1.0.154) _ZN10serde_json2de10from_trait17h431ec194d50a5de7E (one of  (RE-002-node115-thinlto-external-slots-link) | same length, 66 fixed bytes differ |
| `base::fu::read_typed::<alloc::string::String>::{closure#0}` | `0x1504130` | foundation ensure_dirs diagnostic [FDE twin of; relocation destinations unverifi (RE-001-node115-foundation-fde-twins) | same length, 2 fixed bytes differ |
| `base::fu::read_typed::<alloc::string::String>::{closure#2}` | `0x15040b0` | foundation ensure_dirs diagnostic [FDE twin of; relocation destinations unverifi (RE-001-node115-foundation-fde-twins) | same length, 2 fixed bytes differ |
| `base::fu::read_typed::<alloc::string::String>::{closure#3}` | `0x15041b0` | exact copy of node115-fp-ip-config-reader-47739c0; every callee and data referen (RE-001-node115-exact-copy-registration) | same length, 1 fixed bytes differ |
| `base::fu::read_typed::<alloc::string::String>::{closure#1}` | `0x1504280` | exact copy of node115-fp-ip-config-reader-4773910; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 160 bytes built, 163 in the node |
| `std::fs::read_to_string::inner` | `0x5ca4940` | std (rustc-1.95.0-sysroot) _RNvNvNtCsjrHSEGnQ3l9_3std2fs14read_to_string5inner (RE-002-node115-thinlto-constant-references) | different body: 1043 bytes built, 1033 in the node |
| `std::fs::read::inner` | `0x5ca4d50` | std (rustc-1.95.0-sysroot) _RNvNvNtCsjrHSEGnQ3l9_3std2fs4read5inner (RE-002-node115-thinlto-constant-references) | different body: 928 bytes built, 951 in the node |
| `base::fu::is_file` | `0x1500d20` | foundation is_file (RE-009-i3910-storage-relocations-wave2) | different body: 221 bytes built, 291 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-read-typed-string/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-read-typed-string/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
