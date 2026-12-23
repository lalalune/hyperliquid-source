# RE-001 #11390 #3929: functions of node #115 from the alt-l1map-ops harness at other codegen-unit counts

- Component: foundation; dependencies: rust-core. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `abc2cbbaac`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (371 bytes, 363 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4fe3110` | 371 | l1map_copies_bytes20_u64-u3 | `<core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::iter::Iter<((l1map_copies_bytes20_u6` |

Builds: `l1map_copies_bytes20_u64-u3` is [RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/) `Cargo.toml`, target `l1map_copies_bytes20_u64`, 3 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 1 referenced symbols: 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-alt-l1map-ops/Cargo.toml
python3 -B research/work-items/RE-001-node115-alt-l1map-ops-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
