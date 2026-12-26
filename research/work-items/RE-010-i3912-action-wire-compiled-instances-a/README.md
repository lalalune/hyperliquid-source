# RE-010 #3912: is the reused body the instance that #115 has? (first half)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

A raw-equal body does not say for which type a function was compiled: code for two types can have the same bytes outside its relocation
fields, and those are read from #115. 44 action-wire rows carried a body compiled for ANOTHER window whose callees or texts differ from
those of #115 at their own address. Four more windows with the same body belong to the question (0x23c3080, 0x3bdc130, 0x3d59cc0, 0x5b5c100).
`decisions.tsv` has one decision for each of the 48; `reused.tsv` shows the operands that differ between the two places in #115
(callees, texts, constants, tables, Locations, followed through functions of equal code) and what the compiled function has there.

| Decision | Rows |
|---|---:|
| right code, type of an argument open | 2 |
| right type | 29 |
| right type, body rebuilt without option | 8 |
| wrong instance | 9 |

## Wrong instance: 9 rows, now with the body of the right type

| Windows | Body was compiled for | Type now compiled | What #115 shows |
|---|---|---|---|
| 0x2748130 0x3bdf2e0 | Tif | OutcomeSubDeployerActionVariant, visit_enum (serde_json) | the two readers of the variant name (279 and 1,510 bytes) know "registerAndAssociateNamedOutcomeFromTemplate" and four more |
| 0x23c3080 0x3bdc130 | Tif | user account abstraction, visit_enum (serde_json) | the readers (285 and 794 bytes) know eleven names: d, default, dexAbstraction, e / disabled, i / z / u, unifiedAccount / p, portfolioMargin |
| 0x2699d20 0x3b56ed0 | ValidatorProfile for rmp_serde's `FallibleWriter` | ValidatorProfile for `Vec<u8>` | the called write_str is that of Vec<u8> (650 and 532 bytes); `collect_seq` of the program that only writes into Vec<u8> (0x220b550, 0x41350c0) calls these copies |
| 0x3d26a80 0x52066a0 0x5b5c100 | a stand-in {String, 176 opaque bytes} | clone of OutcomeDeployAction {venue: String, operation: OutcomeDeployOperation} | the second field is cloned by OutcomeDeployOperation::clone (4,016, 4,016 and 3,232 bytes); the only callers are the three clones of `Action` |

- 6 rows: **confirmed.** The new body equals #115 at an operand where the old body, compiled as well, does not. 0x23c3080 0x2699d20 0x2748130 0x3b56ed0 0x3bdc130 0x3bdf2e0
- 3 rows: **read from #115 only.** 0x3d26a80 0x52066a0 0x5b5c100. The body equals #115 outside its fields, but the clone of the operation that our build of
  `node115-action-traits` gives has another size (1,595 bytes) than the one that #115 calls, so the compiled code does not confirm the type. #115 shows it:
  the function called for the second field is registered, from RE-001-i3912-outcome-deploy-clone, as the clone of OutcomeDeployOperation.

The 17 bodies are in `placed.bin` (9,391 bytes with those of the next section); the old row is kept whole in `prior_candidate`, owner and tag are unchanged.

## Right type, body rebuilt: 8 copies of the drop of VoteGlobalAction

0x1c5df90 0x24b47e0 0x27811a0 0x34acdc0 0x3d59cc0 0x45347a0 0x4c33480 0x57e2cc0 (793 bytes each). The type was right. The body on main came from
a build with the LLVM option `-import-instr-limit=200`, which its row does not say. Plain rustc gives the same 793 bytes
(`harness/readers/src/bin/drops.rs`, 16 and 4 codegen units), so the rows now carry that body. The copies differ in how much of the drops of
the variants is inlined into the callees; 8 of the 8 have at least one such callee that our builds do not give in the size of #115 (`not compiled equal`), and the type rests on
the order of the variants and on the callees that are equal.

## Right type: 29 rows, no change

- Same type, other copy: the two windows have the same function, and what differs below them are copies of one library or helper function,
  compiled in different units (column `one symbol gives both bodies`; `no common symbol` where our builds give only one of the two sizes).
- The operand of #115 is that of the row's own body, and the window named in the list has another type: Side ("U", "D"), order side ("A", "B"),
  Window ("n", "m"), SubBuilder ("b", "s"), Tif. These rows were corrected by earlier packets; the audit list predates that.
- 0x57aaa60 is the drop of MultiSigPayload, that is of its Box<Action>; its body comes from the drop of `Box<Action>` as well.
- 11 of these rows have a compiled function here in which at least one callee that differs between the two places is not compiled equal: 0x25ce5f0 0x2699aa0 0x2935220 0x36ad180 0x4441090 0x44a87c0 0x468be70 0x46e1690 0x4d80e70 0x53afc70 0x5934a60.
- 5 rows have no compiled function here, their type rests on the operands of #115 and on the packet of the old row: 0x3676830 0x46b1e60 0x518b5e0 0x51aaf40 0x592f850.

## Right code, type of an argument open: 2 rows

0x57a4430 and 0x57a44a0 (settle a planned change of a user outcome) have the same code as 0x28fbb90 and differ in one callee, the function that
applies the change: 0x555bee0, 0x555ad20 and 0x2c25160. The first two have 861 instructions each and differ, apart from calls and addresses, in one
displacement of the state (+0x170a and +0xb9a), which looks like one source for several layouts of the state (inferred). That function has no matched body in the
registry and is a stand-in in the harness, so which state type each copy was compiled for is not shown here. No row was changed.

## How sure

- `instances.json` has every compiled function used here with the class of each operand: 647 equal; 99 name only; 167 other function body; 6 same file, line and column, other folder.
  143 of the equal ones have a difference somewhere below. No text, constant or table that the walk reaches is contradicted by #115; two windows reach
  a Location of itoa whose folder differs (line and column agree).
  "Equal" for a callee means equal code outside its own relocation fields; it does not mean that everything below it is equal.
- The unwind record (FDE, CIE, exception table) of all 67 compiled functions equals that of #115.
- Every relocation field of `placed.bin` is read from #115; `rows.json` says for each what the compiled operand is and, in `type_evidence`,
  how the type is shown.
- Names of types and fields are ours. #115 gives key texts, sizes, callees and freed blocks, not names.
- 0x4215bd0 and 0x518da80 (Trigger): only the type is settled here; whose library source their body needs is the subject of another packet.
- `types::Abstraction` of src/node115-alt-trading-action-deserialize knows one name per variant only; `harness/readers/src/bin/abstraction.rs` has all
  eleven. The crate was not changed here.
- No owner, gate or component record is changed. This is no claim of source or binary equivalence.

## Builds

rustc 1.95.0, opt-level 3, ThinLTO, `overflow-checks = true`; no other flag than v0 symbol names. Libraries are the vendored, unedited copies:
serde 1.0.229, serde_json 1.0.152 (features `raw_value`, `unbounded_depth`), rmp 0.8.14 (0.8.15 is not contradicted either), rmp-serde 1.3.0. The allocator is a stand-in
with the names of jemalloc, so allocator calls count as "name only". `stage.py` copies the harness of an earlier packet (`builds.tsv` names it), sets
these versions and adds the programs of `harness/`; its first lines list the edits. The number of codegen units is a means to get the unit boundaries
of #115, not a claim about its build. First-party harness code has some `inline(never)` marks from the earlier packets.

- `build.sh OUT HARNESS UNITS [FEATURES] [BIN...]`, `link.sh` (nothing is linked), `stage.py`, `locks/`, `harness/`
- `capture.py`, `judge.py`, `instances.py`: capture objects, compare one operand, and the commands below; adapted from
  RE-011-i3917-bridge-compiled-instances
- `graph.json.xz`: the compiled functions kept, with their operands

```
python3 instances.py --check       # recomputes instances.json, reused.tsv, placed.bin and rows.json from graph.json.xz and #115
python3 instances.py --self-test   # moved operand, old body, changed instruction, changed callee; prints how often each control ran
```
