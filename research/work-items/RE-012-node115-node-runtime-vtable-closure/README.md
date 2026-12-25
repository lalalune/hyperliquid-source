# RE-012: vtables that hold node-runtime code, and their slot targets

- Component: `node-runtime`. Issue: #3927.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation (vtable extents, sizes, alignments and slot targets read from the ELF; registry lookups).
  No window, gate or denominator changes.

The identity gate asks for the component vtables as well as its functions. This packet lists every Rust vtable in
`.data.rel.ro` that holds at least one first-party (no dependency tag) node-runtime window or one function that the
[function inventory](../RE-012-node115-node-runtime-function-inventory/README.md) counts without a window (sets B and
C), re-derives each from the ELF, and checks every slot target against the registry. [verify.py](verify.py) uses the
vtable rule of [RE-001 foundation vtable closure](../RE-001-node115-foundation-vtable-closure/README.md) as it stood
before its 2026-12-23 correction. Five rows here with size 0 and alignment above 1 (0x642fc98, 0x64332f8, 0x64aad98,
0x64ab5a8, 0x64b8410) have the shape that correction removed there; they are **not yet checked** against the ELF. A
relocated slot followed by two plain words (size below 1 MiB, power-of-two alignment up to 64) starts a vtable; method
slots run while the next word is relocated, points at an `.eh_frame` function start and does not itself start a vtable.

## Result

| Measure | Count |
| --- | ---: |
| vtables listed and re-derived from the ELF | 133 |
| relocated slots | 195 (20 drop, 175 method) |
| distinct slot targets | 109 |
| slot targets without a registered window | 14 |
| first-party node-runtime windows referenced from `.data.rel.ro` | 87, all inside a listed vtable |
| inventory functions without a window referenced from `.data.rel.ro` | 10: 8 inside a listed vtable, 2 in tokio task vtables |

Slot targets by registered component: node-runtime 173, node-runtime/rust-core 5, foundation/rust-core 3, unregistered
14. 112 vtables are `size 0, align 1` with one method. The most shared targets are clap validator closures:
`0x564e0f0` (String, 28 vtables), `0x561fb30` (String, 14) and `0x56544b0` (u64, 8), registered as the argument
validator closures of `node/src/hl_node.rs`.

## Boxed futures: state sizes

Ten listed vtables have exactly one method and `align 8`; all but `0x64b87e0` have a drop slot. Nine methods are
inventory functions without a window and eight drop slots are functions that RE-001 `owners.tsv.gz` proves to be
drop slots (`sysroot:core`). The shape `[drop, size, align, poll]` is that of a `dyn Future` vtable, so the size word
would be the size of the future the method polls (inference from the shape; that the method is `Future::poll` is not
checked here). If so, rebuilds of these polls must produce futures of these sizes.

| vtable | size | align | drop slot | method |
| --- | ---: | ---: | --- | --- |
| `0x6447230` | 640 | 8 | `0x2a98d90` | `0x2ae1360` |
| `0x64478b8` | 832 | 8 | `0x2a9fca0` | `0x2ad6560` |
| `0x64478d8` | 832 | 8 | `0x2a9e0f0` | `0x2ad5980` |
| `0x649dc38` | 24 | 8 | `0x4e52300` (registered, foundation/rust-core) | `0x4e4cbb0` |
| `0x64b8500` | 2,640 | 8 | `0x5a5c3f0` | `0x5a5e290` |
| `0x64b87e0` | 24 | 8 | none (word 0) | `0x5a35f50` |
| `0x64b8a00` | 184 | 8 | `0x5a579d0` | `0x5a34440` |
| `0x64b8c40` | 264 | 8 | `0x5a3ede0` | `0x5a71040` (registered, node-runtime) |
| `0x64b9188` | 96 | 8 | `0x5a5c580` | `0x5a820d0` |
| `0x64b91a8` | 11,648 | 8 | `0x5a5c610` | `0x5a82670` |

The 14 unregistered slot targets are the eight methods and the six drop slots `0x2a9e0f0`, `0x2a9fca0`,
`0x5a3ede0`, `0x5a579d0`, `0x5a5c3f0` and `0x5a5c610`. Since the 2026-12-22 seed, the drop slots `0x2a98d90`
(node115-fp-serve-future-drop-2a98d90, node-runtime/rust-core) and `0x5a5c580` (node115-core-future-arc-drop-5a5c580,
foundation/rust-core) were registered, and on 2026-12-24 the method `0x2ae1360` (node115-unit-sweep-2ae1360, node-runtime). The drop slots are not in the node-runtime
inventory (drop glue is filed under `sysroot:core`), but each must be compared before these vtables are closed.

## Tokio task vtables

`0x2b1df60` and `0x2b20040` (inventory functions) are slot 0 of seven consecutive relocated words followed by three
plain words. That is the layout of tokio 1.53.1 `runtime::task::raw::Vtable` (`poll`, `schedule`, `dealloc`,
`try_read_output`, `drop_join_handle_slow`, `drop_abort_handle`, `shutdown`, then `trailer_offset`,
`scheduler_offset`, `id_offset`). The plain words, read from the ELF:

| Slot 0 | target | word 7 (trailer_offset) | word 8 (scheduler_offset) | word 9 (id_offset) |
| --- | --- | ---: | ---: | ---: |
| `0x6449fb0` | `0x2b1df60` | 0x390 | 0x20 | 0x30 |
| `0x6449650` | `0x2b20040` | 0x88 | 0x20 | 0x30 |

Inference: these two functions are task `poll` entries (tokio `raw::poll::<T, S>` with the harness and, by their
node/src Locations, the node-runtime future inlined). The trailer offset bounds the task cell of each.

## Limits

- Only vtables of the `[drop, size, align, method...]` shape are found. Tokio task vtables are described only for the two
  inventory functions above; other function-pointer tables are not listed.
- The seed uses the current registry: node-runtime windows registered later inside other vtables appear only after
  `verify.py --seed` is rerun.
- No byte comparison is made here; slot targets are only looked up in the registry.

## Reproduce

```
cd research/work-items/RE-012-node115-node-runtime-vtable-closure
python3 verify.py --seed
python3 verify.py
python3 tables.py
cd ../../..
python3 tools/run_tests.py --only tests/test_node_runtime_vtable_closure_115.py
```

Reseeded after 13d4fcee0a (#3906, RE-001-node115-foundation-node-artifacts-owner) moved node_artifacts windows
from foundation to node-runtime. Fourteen of the moved windows (0x1500a40, 0x1585010, 0x15a0290, 0x15b8ab0, 0x15b8ad0, 0x15b8af0, 0x15b8b10, 0x50d9080, 0x5616b50, 0x57d19b0, 0x5a2f290, 0x5a2f390, 0x5a2f430 and 0x5a2f4d0) are
first-party node-runtime windows referenced from `.data.rel.ro` only through fifteen `size 0, align 1` one-method
vtables (0x63fbe90, 0x63fbeb0, 0x63fbed0, 0x63fbef0, 0x63fbf10, 0x63fbf50, 0x63ff5d0, 0x649b8f8, 0x649b918, 0x649b958, 0x649b978, 0x649b998, 0x649b9b8, 0x64a0020 and 0x64a4548), which RE-001 foundation vtable closure listed until then. `verify.py --seed` adds exactly those fifteen; their slot targets are all registered, so the 17
unregistered targets are unchanged.

[offline.log](offline.log) holds these commands and their output. The test also shifts one listed vtable start by
8 bytes and checks that the re-derivation rejects it.
