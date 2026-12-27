# RE-012-node115-node-runtime-binary-inventory: which functions of node #115 are node-runtime, and what its identity bar still lacks

- Component: `node-runtime` (#3927). Part of it; the issue is not finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. No registry row is changed; `moves.tsv` holds proposals.

## Question

1. Which functions belong to node-runtime, decided from every frame record of the binary instead of from the registry?
2. For the functions counted, what is measured and what is open at each point of the identity bar?

## Result: the list

State of the registry on main at `e9282f2257`, read from a clean copy of that commit. 1,403 functions were looked at, 470 functions (834,367 bytes) count.

| State | functions | bytes |
| --- | ---: | ---: |
| raw-equal | 424 | 484,660 |
| equal outside relocations only | 15 | 9,414 |
| window with another extent (unequal) | 3 | 7,697 |
| no window | 28 | 332,596 |

| Strength of the owner | functions | bytes |
| --- | ---: | ---: |
| strong | 91 | 155,430 |
| probable | 78 | 405,549 |
| weak | 301 | 273,388 |

- **Weak** means that nothing in the body shows an owner: the function is registered under node-runtime and stays there (rule R7). It is counted
  and proves nothing about the owner. All are in `weak.tsv`.
- `open.tsv` lists the counted functions that are not raw-equal, largest first.
- `moves.tsv` lists 482 functions whose owner on main and owner here differ, strong or probable rows only. 448 of them leave node-runtime
  (most are drop glue, which the rules give to rust-core), 34 would come in. None is moved here.
- `undecided.tsv` lists 77 functions without a registered window that touch node-runtime and whose owner nothing shows, or that hold lines of
  both sides of the node crate. They are **not counted**; some of them will turn out to be node-runtime. "Touch" is a weak word: 26 are used by a
  counted function and 7 more use one; the other 44 only touch library code that is registered under node-runtime, or a function that no longer counts.
- 377 rows registered as copies of library code under node-runtime are listed as `library` and not counted.

The first list, RE-012-node115-node-runtime-function-inventory, counted 889 functions from the registry of its day. It is an input here: each of
its functions is in the table.

## Result: the bar

| Point | measured | open |
| --- | --- | --- |
| 1 window equals the function | 470 functions | 28 without a window, 3 with another extent |
| 2 raw-equal | 424 | 15 equal outside relocations only |
| 3 relocation fields | 10,917 recorded fields of 424 windows, each on an operand, none with another recorded destination | 15 raw-equal windows whose rows list no field |
| 4 calls and jumps | 2,044 functions reached | 36 without a window, 609 equal outside relocations only, 2 with another extent |
| 5 `.rodata` | 1,377 addresses | 296 without a data window |
| 5 `.data.rel.ro` | 780 addresses | 75 without a data window |
| 5 `.data` | 26 addresses | 9 without a data window |
| 6 unwind | 378 equal | 81 without a verdict, 10 padding, 1 other call-site ranges |
| content of operands | 3,772 data operands of 375 windows; 849 equal | 2,859 not recorded, 9 never compiled (placeholder), 55 only another path or line |
| reused bodies | 20 windows carry the body of another one | 3 without a text, constant or specific callee that agrees; 7 more where one specific callee agrees and another differs |

`unwind.tsv`, `data.tsv`, `calls.tsv`, `fields.tsv`, `operands.tsv` and `reuse.tsv` have the rows behind each number; `measure.json` and
`operands-counts.json` the totals. For point 4, imports are listed by name in `measure.json`; calls and jumps through a register or a table
(most of the jumps are switch tables) are counted there together, under `calls_through_a_pointer`, and not resolved.

## Method

1. `facts.py` takes extents, calls, address references, panic Locations, derive texts and names of all 135,313 functions from the scan of
   RE-001-node115-staking-binary-inventory, unchanged, and caches the part needed under `work/`.
2. `node_runtime_inventory.py` decides in this order, with the rules of RE-001-node115-ownership-rules:
   a published strong or probable answer of that packet; the owner of the type that the derive text names; own source lines (R5a); a body equal
   to published drop glue; the field names of `VisorTimeLock`, `GossipConfigInner` or `Hardfork`; otherwise main's owner stays, weak.
   - `decisions.tsv` has 86 functions decided by reading, after the published answers. `--check` tests in each body what the row states.
   - A row with a library tag on main that holds an own line of node counts (R2b, probable): only `0x5961a30`, `Vec::from_iter` with a closure of `node/src/visor_time_lock.rs:233` inlined.
   - A line of `node/src` outside `consensus/` is a line of node-runtime. Lines that travel with inlined code (`travelling-lines.tsv`) do not count.
   - *Added here*: such a function that also holds lines of `l1`, `base`, `net_utils` or `info_server` is node-runtime, **probable**: node uses
     those crates and they do not use node, so the code around the inlined parts is node's. With lines of `node/src/consensus/` as well it stays undecided.
     This decides 9 functions that the published rules leave undecided.
     `0x2ae41e0` and `0x2cde430` are not among them: RE-001-i11362-double-listed-owners reviewed both (lines of `hl_node.rs` and `abci/state.rs`) and
     left them undecided until a rule covers inlined `#[track_caller]` lines. They are not counted here and are in `undecided.tsv`.
   - A type owner that rests on a layer, split, payload or holder gives a probable row.
3. The compare state is the verdict of `tools/byte_progress.py` on the rows concerned; rows whose extent differs from the frame record have none.
4. `node_runtime_measure.py` decodes the counted functions a second time and looks up each destination. The unwind verdict takes the committed
   ledgers (`tools/unwind_registry.py`) and the compiled `.eh_frame`/`.gcc_except_table` data windows, as RE-010-i3912-action-wire-unwind-records does.
5. `node_runtime_operands.py` runs the scripts of RE-001-node115-five-operand-audit on the counted windows. Nothing is compiled.

Run: `python3 node_runtime_inventory.py --check`, `python3 node_runtime_measure.py --check`, `python3 node_runtime_operands.py --check`;
output in [offline.log](offline.log). `--write` reads the registry again (about 1.5 GB of memory).

## Corrections

**After an independent review** (GNU objdump text of the whole `.text`, the raw registry files and pyelftools instead of the scripts of this packet). The review found the same
extents, the same 2,159 data addresses and 2,324 code targets, the same 296, 75 and 9 addresses without a data window and the same 38 targets without a window for the list of before.
The list itself had these mistakes; it counted 535 functions (856,604 bytes):

- **78 weak rows were drop glue** (R2, foundation/rust-core, probable). The first version knew only bodies equal to published drop glue. The rule asks for the body: the pointer is the only
  argument, the body only drops fields, and the callees release. The review of the consensus list found the same kind of mistake there.
- **13 bodies of `Hardfork` were missed.** Seven derived Debug bodies (registered under abci: `0x2772400` `0x2787940` `0x2cd5190` `0x2e33800` `0x4d9ab80` `0x59675e0` `0x5aa9630`) write the type name,
  `version` and `round`. Six serializers (consensus: `0x274b890` `0x274b9b0` `0x4d522c0` `0x4d6dbf0` `0x4d6de30`; exchange: `0x4200260`) write exactly these two fields. Only texts of the form
  "struct Hardfork" were looked for. All are probable, like the readers: the owner of the type is a split, and the type rule T3 says l1-shared.
- **`0x5961a30` was left out** as library code although it holds an own line, see Method.
- **`0x5a72a20` and `0x5a72c10` are consensus** (they write `HeartbeatJailingConfig`; the consensus list counts them), and `0x57c3920` passes the type name `IndexedArtifactSerde` (foundation, probable).
- Five weak rows are strong: the Debug bodies of `PriorityRate` (`0x241ea90` `0x2453910` `0x50d8a20` `0x51f5840`) and of `GossipConfigInner` (`0x5656a20`).
- `0x4dfe550` and `0x561b550` got windows under node-runtime since then and are counted, weak.

**Before that:** the first version of this packet (9908e59a54) was measured in a checkout that held registry shards nobody had committed. It listed
`0x6442ac0`, `0x453040` and `0x459530` as covered by data windows that main does not have. This version is measured from main alone.

## Limits

- Some weak rows still have a label that speaks for another owner: `ThreadRng::gen_range` (`0x2933eb0` `0x5a8a350`), a writer of `PriorityRateDelayParams` (`0x3bef4a0`, a type of exchange by its reader texts),
  `ErrDurGuard` (undecided type). A label is no evidence, so they stay until the body is read. Six more bodies with a drop label stay weak because they fail the test: `0x2aaea40` `0x2c95250` reach a first-party line,
  `0x2ac67f0` `0x2ca8ff0` have many stores, `0x4fb52e0` is a hand-written Drop, and `0x2a90e10` also formats an error.
- 301 of the counted functions are weak. If their types become known, the count changes.
- 46 functions of the list have no raw-equal window yet, so the numbers for unwind, operands and fields cover less than the list; calls and data
  are read from #115 and cover all of it.
- Relocation destinations were filled from #115 (owner decision of 2026-12-17). That a field sits on an operand and that its recorded destination
  agrees says nothing about what the compiled operand pointed to. That is the row "content of operands", and "not recorded" is open, not a pass. The row covers data operands; whether the compiled callee of a
  direct call is the function that #115 calls is examined only for the windows in `reuse.tsv`.
- An existing data window is taken as registered. Whether its Locations came from a probe with the path and line of #115 is not examined here.
- "Without a verdict" for unwind means that no committed record compares it; it is not a difference.
- The owner of a function called only from node-runtime is a lead and decides nothing here.
