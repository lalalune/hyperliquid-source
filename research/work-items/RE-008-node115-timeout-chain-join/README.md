# Parallel check of a timeout certificate over a ring buffer: the join of its two halves

- Component: foundation; dependencies: vendored-crates. Issues: #3926, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `cb571afb2d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (980 bytes, 949 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5aac2c0` | 980 | u7 | `rayon Chain::drive_unindexed of the parallel timeout-certificate check over the two halves of a ring buffer, join and in_worker inlined` |

Builds: `u7` is `harness/Cargo.toml`, 7 units.

0x5aac2c0 is what `par_iter().try_for_each(check)` runs for the ring-buffer form of the hybrid map: rayon's `Chain::drive_unindexed` over the two slices of the buffer, with `rayon::join`, `Registry::in_worker` and the `TryReduce` reducer inlined. Its only caller is 0x564b510, the `drive_unindexed` of the map's own parallel iterator (ring buffer or tree). It continues [RE-002-node115-timeout-verify-jobs](../RE-002-node115-timeout-verify-jobs/README.md), whose harness it starts from and where the element types and the 72-byte error enum are described.

What the code showed about the source: the map has a parallel iterator type of its own, an enum of the ring-buffer and the tree iterator, whose `drive_unindexed` matches on the form (the other packet matched before the call, which makes a different caller); the cold path of `in_worker`, taken outside a worker thread, is inlined and calls `LocalKey::with` (0x4f0c230) with the lock latch.

Build devices: seven codegen units and one filler function that makes the unit of the crate root large. Found by a random search over subsets of five filler functions and seven unit counts, at its fourth build; the search stopped there. In the closest builds before it, `in_worker_cold` stayed a call. They say nothing about the node's own units. The four steps of the check are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 3 equal body; 1 different body; 1 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon_core::join::join_context::<rayon_core::join::join::call<core::result::Result<(), nod` | `0x59defb0` | rayon_core::join::join_context::<rayon_core::join::join::call<core::result::Resu (RE-002-node115-timeout-verify-jobs) | different body: 1408 bytes built, 1472 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-timeout-chain-join/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-timeout-chain-join/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
