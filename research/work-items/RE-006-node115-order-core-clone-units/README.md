# RE-006 #3929: functions of node #115 from the order-core-clone harness at other codegen-unit counts

- Component: consensus; dependencies: none. Issues: #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bb37717f3d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (703 bytes, 676 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x59678c0` | 703 | order_core_clone_bin-u2 | `<order::OrderCore as core::clone::Clone>::clone` |

Builds: `order_core_clone_bin-u2` is [RE-006-node115-order-core-clone](../RE-006-node115-order-core-clone/) `Cargo.toml`, target `order_core_clone_bin`, its own crates at 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 2 not compiled by this harness; 1 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-order-core-clone/Cargo.toml
python3 -B research/work-items/RE-006-node115-order-core-clone-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
