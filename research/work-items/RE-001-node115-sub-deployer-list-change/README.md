# Sub-deployer changes of an outcome deployer

- Component: exchange; dependencies: none. Issues: #3919, #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8313bd26f8`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (4,392 bytes, 4,182 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c06ca0` | 2,179 | out | `Change the sub-deployers of one outcome deployer; nothing is stored when a change fails` |
| `0x469eb80` | 2,213 | main | `Apply a list of sub-deployer changes to a copy of the outcome table: repeat and limit checks` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg=r0', '--cfg=r1', '--cfg=r3', '--cfg=u1', '--cfg=u2', '--cfg=u3', '--cfg=u4', '--cfg=u5', '--cfg=u6', '--cfg=u7', '--cfg=u8', '--cfg=u9', '--cfg=u10']`; `out` is `harness/Cargo.toml`, 12 units, flags `['--cfg=a1', '--cfg=r1', '--cfg=r2', '--cfg=r3', '--cfg=r4', '--cfg=u1', '--cfg=u2', '--cfg=u3', '--cfg=u4', '--cfg=u5', '--cfg=u6', '--cfg=u8', '--cfg=u9', '--cfg=u10', '--cfg=u11']`.

Two functions behind the outcome operation that edits the sub-deployers of a deployer. They complete the chain of 0x3ce91a0 (RE-001-node115-outcome-sub-deployer-retain).

Observed in the node code

- 0x3c06ca0 looks up a 20-byte key in the hybrid map at +0x140 of its first argument (rows of 0x68 bytes, value of 0x50 bytes at +0x18 of the row) and returns the bare tag 0xef when it is
  absent. It copies the table at +0x18 of the value, calls 0x469eb80 with that copy and the list, and passes an error on. After success it looks the key up a second time and replaces the table.
  The list (22-byte rows, alignment 1) is released at the end in every case. Tag 0x1a2 stands for `Ok`.
- 0x469eb80 copies the table once more and keeps a set of the pairs (action, user) that it has seen. List row: +0 allow, +1 action, +2 user. A pair that occurs twice gives "duplicate sub-deployer",
  also when the flag differs. Otherwise the user is inserted into or removed from the set of the action. Then empty sets are taken out (0x3ce91a0), and more than three users in one of the
  sets give "too many sub-deployers". Both errors have tag 0x191 with a pointer and the length 0x16 at +8 and +0x10: a `&'static str`, no allocation.
- 0x469eb80 is the twin of 0x469e2e0 (RE-007-node115-dex-registry-sub-deployers-changed) without the deployer check and with a key of five values.
- The three callers of 0x3c06ca0 (0x2c59960, 0x55cfe90, 0x55d1ff0) reach it through a pointer slot.

Inferred: all names, and the meaning of the other fields of the deployer record and of the first argument, which are plain words here.

Spelling: the node stages the copy through a temporary. `get(..).map(|d| d.table.clone())` and `Some(old).cloned()` give that; `let Some(d) = get(..) else ..; d.table.clone()` gives 2,053 bytes for 0x3c06ca0.

Build devices: one crate built twice, with 5 units for 0x469eb80 and 12 for 0x3c06ca0; extra users of B-tree operations (`take_user` to `reset_table`, module `many`) and filler functions (`root_0` to
`root_19`) behind the `--cfg` names in cases.json, found by a search over such sets; `a1` adds the caller. The first build exports `changed` under its plain name. They decide how rustc merges the units
and say nothing about the node's own calls. The map and the harness layout come from RE-007-node115-dex-registry-sub-deployers-changed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 17 equal body; 2 different body; 1 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_sub_deployer_changes::changed` | `0x469eb80` | nothing | different body: 2544 bytes built, 2213 in the node |
| `<node115_sub_deployer_changes::l1_map::Entry<node115_sub_deployer_changes::Action, alloc::` | `0x3f19760` | foundation base/src/l1_map Entry::or_default monomorphization (RE-012-node115-wa (RE-001-node115-l1map-dispatch-references) | different body: 378 bytes built, 377 in the node |
| `<alloc::collections::vec_deque::VecDeque<(node115_sub_deployer_changes::Action, alloc::col` | `0x4583c50` | Rust dependency template from (RE-002-node115-deps-wave-copies) | same length, 13 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-sub-deployer-list-change/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-sub-deployer-list-change/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
