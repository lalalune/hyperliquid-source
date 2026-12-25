# Sequence reader of a sorted map with rows of 40 bytes

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `04cfc17eb8`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (751 bytes, 697 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x59bff80` | 751 | main | `L1Map visit_seq over serde SeqDeserializer, rows of 40 bytes (example type: spot id to optional range)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x59bff80 (751 bytes) is a `visit_seq` that the rmp-serde `any_inner` at 0x48be2f0 calls. It walks a slice of buffered `u8` values (serde's `SeqDeserializer`, panic location serde_core value.rs:1096:17). The first allocation holds at most 0x6666 rows (1 MiB divided by 40). Each buffered `u8` goes to the default `Visitor::visit_u8` (0x5897510), which refuses it. When the vector is full it grows through `RawVec::grow_one` 0x43bbc60. The rows go to `from_unique_rows` (0x4db2f80); its `None` gives the error "duplicate key". The rows that are left are dropped through 0x5949200.
Inferred: the names. The row type in the harness is a spot id with an optional range; it is an example that compiles to the same bytes. Another row of the same size and the same drop would do as well.
Harness: crate `r` (`user_rows`) reads several of these maps; `family_b`, its integer crate `u` and `state_map_b` hold the key and value types and the map. All are copies of the crates in RE-001-node115-l1map-hinted-user-rows (this project). All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- 12 codegen units for crate `user_rows`.
- `#[inline(never)]` on the conversion of the book user state.
- Extra maps, readers and drops (`vault`, `perp`, `lev`, `opt`, `md`, `x0` to `x5`, `v1`, `v2`, `d1` to `d3`), leaked results (`fg`) and filler functions (`f0` to `f5`, `g0`, `g1`). They only decide which code shares a unit. The set was not reduced: it is the first one that gave the equal body.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the type of the rows.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 6 equal body; 2 not compiled by this harness; 1 static or table; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `state_map_b::map::L1Map<K,V>::from_unique_rows` | `0x4db2f80` | same compiled body as node115-fp-map-row-variants-3cb67f0, but 1 of 11 callee/da (RE-001-node115-exact-copy-registration) | different body: 788 bytes built, 472 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_core/src/de/value.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-seq-user-range/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-seq-user-range/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
