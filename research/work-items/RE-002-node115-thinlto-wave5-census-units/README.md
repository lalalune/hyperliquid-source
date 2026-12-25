# RE-002 #11389 #3929: functions of node #115 from the thinlto-wave5-census harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `724f3d1641`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete functions of the node (447 bytes, 417 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x159a520` | 447 | thinlto_w5_btree-u8 | `<rmp_serde::encode::MaybeUnknownLengthCompound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config:` |

Builds: `thinlto_w5_btree-u8` is [RE-002-node115-thinlto-wave5-census](../RE-002-node115-thinlto-wave5-census/) `w5_btree/Cargo.toml`, target `thinlto_w5_btree`, 8 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 2 equal body; 1 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x159f130` | nothing | different body: 744 bytes built, 718 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-thinlto-wave5-census/w5_btree/Cargo.toml
python3 -B research/work-items/RE-002-node115-thinlto-wave5-census-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
