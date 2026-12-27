# RE-012-node115-node-runtime-binary-inventory: which functions of node #115 are node-runtime, and what its identity bar still lacks

- Component: `node-runtime` (#3927). Part of it; the issue is not finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. No registry row is changed; `moves.tsv` holds proposals.

## Question

1. Which functions belong to node-runtime, decided from every frame record of the binary instead of from the registry?
2. For the functions counted, what is measured and what is open at each point of the identity bar?

## Result: the list

State of the registry in this checkout when `--write` ran. 1,400 functions were looked at, 534 functions (877,017 bytes) count.

| State | functions | bytes |
| --- | ---: | ---: |
| raw-equal | 486 | 499,547 |
| equal outside relocations only | 12 | 7,247 |
| window with another extent (unequal) | 3 | 7,697 |
| no window | 33 | 362,526 |

| Strength of the owner | functions | bytes |
| --- | ---: | ---: |
| strong | 86 | 153,790 |
| probable | 66 | 422,046 |
| weak | 382 | 301,181 |

- **Weak** means that nothing in the body shows an owner: the function is registered under node-runtime and stays there (rule R7). It is counted
  and proves nothing about the owner. All are in `weak.tsv`.
- `open.tsv` lists the counted functions that are not raw-equal, largest first.
- `moves.tsv` lists 387 functions whose owner on main and owner here differ, strong or probable rows only. 367 of them leave node-runtime
  (most are drop glue, which the rules give to rust-core), 20 would come in. None is moved here.
- `undecided.tsv` lists 82 functions without a registered window that touch node-runtime and whose owner nothing shows, or that hold lines of
  both sides of the node crate. They are **not counted**; some of them will turn out to be node-runtime.
- 376 rows registered as copies of library code under node-runtime are listed as `library` and not counted.

The first list, RE-012-node115-node-runtime-function-inventory, counted 889 functions from the registry of its day. It is an input here: each of
its functions is in the table.

## Result: the bar

| Point | measured | open |
| --- | --- | --- |
| 1 window equals the function | 534 functions | 33 without a window, 3 with another extent |
| 2 raw-equal | 486 | 12 equal outside relocations only |
| 3 relocation fields | 11,481 recorded fields of 484 windows, each on an operand, none with another recorded destination | 14 raw-equal windows whose rows list no field |
| 4 calls and jumps | 2,237 functions reached | 45 without a window, 678 equal outside relocations only, 3 with another extent |
| 5 `.rodata` | 1,381 addresses | 308 without a data window |
| 5 `.data.rel.ro` | 785 addresses | 76 without a data window |
| 5 `.data` | 26 addresses | 9 without a data window |
| 6 unwind | 433 equal | 90 without a verdict, 10 padding, 1 other call-site ranges |
| content of operands | 3,655 data operands of 361 windows; 849 equal | 2,746 not recorded, 9 never compiled (placeholder), 51 only another path or line |
| reused bodies | 40 windows carry the body of another one | 4 without a text, constant or specific callee that agrees |

`unwind.tsv`, `data.tsv`, `calls.tsv`, `fields.tsv`, `operands.tsv` and `reuse.tsv` have the rows behind each number; `measure.json` and
`operands-counts.json` the totals. For point 4, imports are listed by name in `measure.json`; calls through a pointer are counted there and not resolved.

## Method

1. `facts.py` takes extents, calls, address references, panic Locations, derive texts and names of all 135,313 functions from the scan of
   RE-001-node115-staking-binary-inventory, unchanged, and caches the part needed under `work/`.
2. `node_runtime_inventory.py` decides in this order, with the rules of RE-001-node115-ownership-rules:
   a published strong or probable answer of that packet; the owner of the type that the derive text names; own source lines (R5a); a body equal
   to published drop glue; the field names of `VisorTimeLock` or `GossipConfigInner`; otherwise main's owner stays, weak.
   - A line of `node/src` outside `consensus/` is a line of node-runtime. Lines that travel with inlined code (`travelling-lines.tsv`) do not count.
   - *Added here*: such a function that also holds lines of `l1`, `base`, `net_utils` or `info_server` is node-runtime, **probable**: node uses
     those crates and they do not use node, so the code around the inlined parts is node's. With lines of `node/src/consensus/` as well it stays undecided.
     This decides 11 functions that the published rules leave undecided.
   - A type owner that rests on a layer, split, payload or holder gives a probable row.
3. The compare state is the verdict of `tools/byte_progress.py` on the rows concerned; rows whose extent differs from the frame record have none.
4. `node_runtime_measure.py` decodes the counted functions a second time and looks up each destination. The unwind verdict takes the committed
   ledgers (`tools/unwind_registry.py`) and the compiled `.eh_frame`/`.gcc_except_table` data windows, as RE-010-i3912-action-wire-unwind-records does.
5. `node_runtime_operands.py` runs the scripts of RE-001-node115-five-operand-audit on the counted windows. Nothing is compiled.

Run: `python3 node_runtime_inventory.py --check`, `python3 node_runtime_measure.py --check`, `python3 node_runtime_operands.py --check`;
output in [offline.log](offline.log). `--write` reads the registry again (about 1.5 GB of memory).

## Limits

- 382 of the counted functions are weak. If their types become known, the count changes.
- 48 functions of the list have no raw-equal window yet, so the numbers for unwind, operands and fields cover less than the list; calls and data
  are read from #115 and cover all of it.
- Relocation destinations were filled from #115 (owner decision of 2026-12-17). That a field sits on an operand and that its recorded destination
  agrees says nothing about what the compiled operand pointed to. That is the row "content of operands", and "not recorded" is open, not a pass.
- An existing data window is taken as registered. Whether its Locations came from a probe with the path and line of #115 is not examined here.
- "Without a verdict" for unwind means that no committed record compares it; it is not a difference.
- The owner of a function called only from node-runtime is a lead and decides nothing here.
