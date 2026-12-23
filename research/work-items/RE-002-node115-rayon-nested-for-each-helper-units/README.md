# RE-002 #11389 #3929: functions of node #115 from the rayon-nested-for-each-helper harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `246b14be08`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (525 bytes, 471 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x29f90f0` | 525 | scan_bridge_probe-u1 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterMutProducer<scan_bridge_probe` |

Builds: `scan_bridge_probe-u1` is [RE-002-node115-rayon-nested-for-each-helper](../RE-002-node115-rayon-nested-for-each-helper/) `probe/Cargo.toml`, target `scan_bridge_probe`, 1 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 5 equal body; 2 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterMutProducer<in` | `0x3ec0880` | rayon 1.10.0 bridge_producer_consumer::helper<IterMutProducer<Bucket<User, V>>,  (RE-007-i3912-scan-bridge-helpers) | different body: 447 bytes built, 359 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2955f80` | rayon_core 1.12.1 _ZN10rayon_core4join12join_context28_$u7b$$u7b$closure$u7d$$u7 (RE-009-i3923-rayon-foreach-joins-115) | different body: 1102 bytes built, 1219 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rayon/src/slice/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-nested-for-each-helper/probe/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-nested-for-each-helper-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
