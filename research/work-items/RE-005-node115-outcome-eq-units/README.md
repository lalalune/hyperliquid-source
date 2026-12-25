# RE-005 · Equality of outcome deployment operations in four codegen units

- Component: action-wire; dependencies: none. Issues: #3912, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `cd2fefc808`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (4,707 bytes, 4,304 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26f81a0` | 1,144 | units | `OutcomeDeployOperation::eq, imported template loop inline (0x26f81a0)` |
| `0x293a3a0` | 1,117 | units | `OutcomeDeployOperation::eq in the unit of the template types (0x293a3a0)` |
| `0x2e46010` | 1,241 | units | `OutcomeDeployOperation::eq in the unit of the sub-deployer rows (0x2e46010)` |
| `0x37b9d30` | 1,205 | names | `OutcomeDeployOperation::eq in the unit of the name pair (0x37b9d30)` |

Builds: `units` is `harness/Cargo.toml`, 16 units; `names` is `harness/Cargo.toml`, 16 units.

## What the functions do

The four functions are the derived `PartialEq::eq` of the 13-variant outcome deployment operation (type and field names inferred by the packets named below). They compare the variant tags, then the payload
through a 13-entry switch. The bodies differ from each other only in which slice comparisons are inlined and in one shared tail.

- `0x293a3a0` (1,117 bytes): called by the vote comparison 0x2937a80. The loop over templates (stride 0x98) is inline, the list of template instances goes through 0x2941740, the slice comparison with its length check.
- `0x26f81a0` (1,144 bytes): the template loop is inline but calls 0x2939bb0, the `Template::eq` of the unit of 0x293a3a0, while the direct comparison calls this unit's own copy 0x26eaec0. So the loop was imported by ThinLTO.
- `0x2e46010` (1,241 bytes): as before, and the loop over the 22-byte sub-deployer rows is inline.
- `0x37b9d30` (1,205 bytes): the loop over name pairs is inline; the template loop is out of line (0x44e6060, 345 bytes, with `Template::eq` inlined).

## Why they were still open (observed in builds)

RE-001-node115-alt-vote-ordering has the same types in one module and gives 1,104 bytes. Two things were missing.

1. **Home units.** `<[T] as SlicePartialEq>::equal_same_length` is compiled in the unit of the module that defines `T`. It is inlined in a user of that unit, and other units import or call it. Here the text, the name pair, the sub-deployer rows and the
   other action types are in modules of their own, and each module that needs one has a user of the comparison. The first build has users in the module of the templates, in the module of the sub-deployer rows and in a module without types. The second build
   (feature `names-unit`) has its user in the module of the name pair instead of the module of the templates.
2. **MIR inlining.** With plain derived wrappers rustc 1.95.0 inlines the comparisons of `TemplateInstance` (MIR cost between 90 and 95) and `SettleQuestion2` (between 95 and 100) into the enum, because the limit for `#[inline]` functions is 100 (costs measured with
   `-Zinline-mir-hint-threshold`, for diagnosis only). In the node both survive to LLVM: `TemplateInstance::eq` is called (0x262f480, 0x283c9b0, 0x2cf1210, 0x35c4340), because the call is in a block below LLVM's 2% cold limit. A comparison of
   `UnvalidatedCollection` that goes through an accessor adds the missing cost. The accessor is an inference from this effect; nothing in the node names it.

The second build also contains bodies equal to 0x4e0a200 (1,093 bytes) and 0x5432280 (1,188 bytes), which RE-005-outcome-eq-4e0a200 and RE-005-i3912-outcome-eq-upper matched with `#[inline(never)]` helpers and a hand-written loop.

Build devices: 16 codegen units, filler functions that keep small modules above rustc's minimum unit size, function pointers as further users of the comparison. The types come from RE-001-node115-alt-vote-ordering.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 30 referenced symbols: 25 equal body; 4 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<outcome_eq_units::l1_map::L1Map<outcome_eq_units::text::Text, outcome_eq_units::text::Tex` | `0x2e3b250` | foundation L1Map<48B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 863 bytes built, 425 in the node |
| `<outcome_eq_units::l1_map::L1Map<outcome_eq_units::text::Text, outcome_eq_units::text::Tex` | `0x3d231d0` | foundation L1Map<48B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 863 bytes built, 425 in the node |
| `<alloc::collections::btree::map::BTreeMap<outcome_eq_units::action::OutcomeSettlement, all` | `0x246d940` | exact copy of node115-aw-settlement-iterator-5241290; every callee and data refe (RE-001-node115-exact-copy-registration) | different body: 1344 bytes built, 1419 in the node |
| `<alloc::collections::btree::map::BTreeMap<outcome_eq_units::action::OutcomeSettlement, all` | `0x392be20` | exact copy of node115-aw-settlement-iterator-5241290; every callee and data refe (RE-001-node115-exact-copy-registration) | different body: 1344 bytes built, 1419 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-outcome-eq-units/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-outcome-eq-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
