# RE-004 #3929: functions of node #115 from the i3913-a-trial-rates harness at other codegen-unit counts

- Component: foundation; dependencies: none. Issues: #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `62203ff0c4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (336 bytes, 325 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x421e4e0` | 336 | lib-u1 | `fee_decimal::rate` |

Builds: `lib-u1` is [RE-004-i3913-a-trial-rates](../RE-004-i3913-a-trial-rates/) `Cargo.toml`, target `trial_rates`, 1 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `fee_decimal::parse_decimal` | `0x43099f0` | exact decimal text with f64 fallback (RE-010-i3914-l1-shared-relocations-wave1) | different body: 596 bytes built, 502 in the node |
| `core::ptr::drop_in_place<fee_decimal::Error>` | `0x42320d0` | core::ptr::drop_in_place of the shared Error with address-taking I/O drop, calle (RE-001-i3925-vaults-error-drop) | different body: 224 bytes built, 842 in the node |
| `<rust_decimal::decimal::Decimal as num_traits::cast::ToPrimitive>::to_f64` | `0x5c44b40` | rust_decimal 1.36.0 (overflow-checks): _ZN80_$LT$rust_decimal..decimal..Decimal$ (RE-002-node115-vendor-overflow-census) | different body: 838 bytes built, 669 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-i3913-a-trial-rates/Cargo.toml
python3 -B research/work-items/RE-004-i3913-a-trial-rates-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
