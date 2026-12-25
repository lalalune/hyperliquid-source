# RE-002 #11389 #3929: functions of node #115 from the thinlto-std-vendor-census harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `026131407d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (626 bytes, 605 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d517e0` | 626 | thinlto_sv1-u2 | `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` |

Builds: `thinlto_sv1-u2` is [RE-002-node115-thinlto-std-vendor-census](../RE-002-node115-thinlto-std-vendor-census/) `sv1/Cargo.toml`, target `thinlto_sv1`, 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 4 different body; 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::uint::write_u16::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d51d10` | rmp (0.8.14) _ZN3rmp6encode4uint9write_u1617h29f2e8680b18d3d1E (RE-002-node115-rmp-encode-link) | different body: 411 bytes built, 397 in the node |
| `rmp::encode::uint::write_u32::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d51f40` | rmp (0.8.14) _ZN3rmp6encode4uint9write_u3217hed0ca4b8b2f427d4E (RE-002-node115-rmp-encode-link) | different body: 402 bytes built, 395 in the node |
| `rmp::encode::uint::write_u64::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d520d0` | rmp (0.8.14) _ZN3rmp6encode4uint9write_u6417ha8f3c776605dbc60E (RE-002-node115-rmp-encode-link) | different body: 419 bytes built, 404 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x43bd910` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml
python3 -B research/work-items/RE-002-node115-thinlto-std-vendor-census-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
