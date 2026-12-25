# RE-001 #11390 #3929: functions of node #115 from the i3917-bridge-selection-sets harness at other codegen-unit counts

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `cec8f66b81`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (415 bytes, 381 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5348950` | 415 | addrs-u6 | `<alloc::collections::btree::set::BTreeSet<[u8; 20]> as core::iter::traits::collect::FromIterator<[u8; 20]` |

Builds: `addrs-u6` is [RE-001-i3917-bridge-selection-sets](../RE-001-i3917-bridge-selection-sets/) `probe/Cargo.toml`, target `addrs`, its own crates at 6 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::vec::Vec<[u8; 20]> as alloc::vec::spec_from_iter::SpecFromIter<[u8; 20], keys::It<` | `0x5b8df90` | Vec of 20-byte addresses absent from a set (RE-008-i3926-active-signer-snapshot) | different body: 447 bytes built, 1200 in the node |
| `core::slice::sort::stable::driftsort_main` | `0x152dac0` | core (rustc-1.95.0-sysroot) _ZN4core5slice4sort6stable14driftsort_main17h3b66627 (RE-002-node115-driftsort-fields) | different body: 317 bytes built, 326 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-i3917-bridge-selection-sets/probe/Cargo.toml
python3 -B research/work-items/RE-001-i3917-bridge-selection-sets-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
