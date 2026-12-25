# the plan that splits an amount into both sides of an outcome

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d74ecd147c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (498 bytes, 460 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c025e0` | 498 | main | `Registry::split_plan: plan that splits an amount into both sides of an outcome (1,000 to one unit of each side)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Replaces the unequal row of RE-007-i3916-outcome-split-plan, whose build differed from the node in one compare and jump (`cmp r13, 0x3e7; ja` against
`cmp r13, 0x3e8; jae`). The types, the meaning of the fields, `exercise` and most of
`split_plan` are adapted from that packet; new are the lookup function `outcome`, which is consumed with `?`, and the row type.

What closes the gap: the outcome is looked up by a function of its own that returns `Result<&Outcome, u8>` and is consumed with `?`. With `get(..).map(..).ok_or(4)?`
in the body, the block of the missing outcome stands between the compare and the block of `Ok(None)`. LLVM inverts a branch whose target is the next block, so the order of
these blocks decides between the two forms of the compare. The spelling of the test itself (`units == 0`, `> 0`, `!= 0`, `match`) has no effect. The helper is also a
function of the node: 0x3c068c0, registered from RE-007-i3916-risk-relocations-wave1.

Observed in the bytes: the outcome of the input is looked up in the map at +0x90 of the state (code 4 when it is missing); units are the input amount divided by 1,000;
zero units give the value without a plan; otherwise the plan has one leg equal to the input and two legs of `units`, one for the token at +0x18 and one for the token at
+0x38 of the row. Inferred: all names, and the variants of the plan kind that are not built here.

Build devices: 16 codegen units; `split_plan` is `#[inline(never)]` and taken by address, because the node calls it through its GOT; `exercise` gives the map functions more
users so that hash and lookup stay out of line; stand-in types for the state, the row and the plan reproduce sizes and offsets only.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 equal body; 2 not compiled by this harness; 1 different body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<u64, outcome_split::Outcome>>::hash::<u64>` | `0x47172c0` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h19dee1 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 371 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-outcome-split-plan/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-outcome-split-plan/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
