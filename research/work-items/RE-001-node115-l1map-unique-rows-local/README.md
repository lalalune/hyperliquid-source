# L1Map from unordered rows, called only from its own unit

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ba9bed7a80`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (447 bytes, 421 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1506c80` | 447 | main | `l1map_unique_rows::from_unique_rows` |

Builds: `main` is `harness/Cargo.toml`, target `unique_rows`, 1 units.

`0x1506c80` builds the node's ordered map (`L1Map`) from unordered rows of 40 bytes: sort by the first 20 bytes, give up when two neighbours have the same
key, then keep the rows as a ring when there are at most 64 of them and as a tree when there are more. It has two callers, `0x150dc30` and `0x150df90`,
the `visit_map` and `visit_seq` of the JSON reader of this map; both turn the missing result into the error `duplicate key`.

It is the body of `0x4dbd710` (RE-001-node115-alt-l1map-bulk) without the last-but-one instruction `mov rax, rbx`, which returns the address of the result.

Why it is missing: LLVM's argument promotion takes the `sret` mark, and with it the returned address, from a function that is local to its object file and is
only called directly. The earlier harness took a function pointer to every instance. Here both callers are ordinary calls in the same module, and the function
has no `#[inline(never)]`: rustc 1.95 exports a reachable generic function with that attribute from a library crate, so it would not be local.

Observed: row size, key length, the limit 64, the two callers and the panic-free path for duplicates. Inferred: all names; the second 20 bytes of a row could
be any value of that size without drop glue. Build devices: one codegen unit, a library crate with a small program that uses it (so that the sort is reached
through the GOT as in the node), and two stand-in callers. The map type is `l1_map.rs` of RE-001-node115-alt-l1map-insert, unchanged.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 3 equal body; 1 static or table; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<K,V> as core::iter::traits::collect::FromIterato` | `0x1533450` | <alloc::collections::btree::map::BTreeMap<alt_state_decode::User, alt_state_deco (RE-008-alt-global-votes) | different body: 383 bytes built, 681 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-unique-rows-local/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-unique-rows-local/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
