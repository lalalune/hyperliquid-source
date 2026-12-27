# RE-011 #3918: function list of evm, decided from the binary

- Component: `evm` (part of #3918). No gate changes and no window moves. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up evm, if the list is not taken from the registry, and what does the identity bar still miss for them?
- Rules: [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7, T1 to T4). Method and scripts: the
  [staking inventory](../RE-001-node115-staking-binary-inventory/README.md).

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **633** | **1,137,544** |
| of these, proved by a type, key set or Location (strong) | 295 | 758,618 |
| probable | 235 | 299,504 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 103 | 79,422 |
| Registered under evm on main, without a dependency tag | 614 | 1,072,460 |

581 of them are raw-equal, 32 are equal outside relocation fields, 17 have no window and 3 have one with a compiled body of another length (`other-extent`).
All states are those of main at `3623adcf1b`, without unlanded work.
[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 6,525 functions examined.

**Owned, not matched** ([open.tsv](open.tsv)):

| Function | Bytes | What it is |
| --- | ---: | --- |
| `0x29a6b90` | 12,999 | its only Locations are in l1/src/evm/hyper_evm.rs |
| `0x44ef480` | 6,994 | pretty JSON writer of TransactionWire, second copy |
| `0x2334200` | 6,536 | pretty JSON writer of TransactionWire |
| `0x547e630` | 5,034 | one read-only EVM call |
| `0x38bf120` | 4,908 | CoreWriter action parser |
| `0x434bda0` | 4,678 | system contract step of an EVM block |
| `0x38e93e0` | 4,564 | read precompile handler |
| `0x38e81a0` | 3,222 | read precompile handler |
| `0x38e5070` | 3,205 | read precompile handler |
| `0x38e1760` | 3,125 | read precompile handler |
| `0x433dc40` | 2,908 | block environment of the EVM chain |
| `0x38e23a0` | 2,666 | read precompile handler |
| `0x38e06a0` | 2,481 | read precompile handler |
| `0x38e6d40` | 2,479 | read precompile handler |
| `0x433bcf0` | 2,265 | storage load of the EVM database |
| `0x38e2e10` | 2,016 | read precompile handler |
| `0x38e5d00` | 1,964 | read precompile handler; registered as extent-mismatch, compiled 1,974 B |
| `0x38e1060` | 1,782 | read precompile handler; registered as extent-mismatch, compiled 1,806 B |
| `0x38e41f0` | 1,676 | read precompile handler; registered as extent-mismatch, compiled 1,708 B |
| `0x2336d60` | 755 | pretty JSON writer of SignedAuthorizationWire |

**Owner moves proposed** ([moves.tsv](moves.tsv)): 98. None is made here. 50 in and 41 out may be made; 0 in and 7 out touch action-wire and
need a yes. A weak row never changes an owner.

**Not counted, but close to evm:** 59 undecided functions (`summary.json`). The ones that matter for the count:
the block runners `0x2c71eb0`, `0x5486720`, `0x54897e0` (Locations of hyper_evm.rs and of exchange.rs);
the transaction loops `0x29a1290`, `0x4345480`, `0x433e7a0` (revm code with node code inlined); and `0x42100c0`, `0x4344040`, `0x38c0510`, which only evm steps
call; `0x4210fa0` among the pool functions and `0x5acd160`, which copies signed transactions. `0x22d9070`, `0x2962aa0`, `0x296e2b0`, `0x29837a0`, `0x4326360`, `0x4e33680` are generics of revm (R2): they need windows, but under foundation/vendored-crates.
The block builders `0x5601e50` and `0x5605ee0` are exchange by [RE-001-i11362-double-listed-owners](../RE-001-i11362-double-listed-owners/README.md).

**Counted twice** ([contested.tsv](contested.tsv)): the abci list counts 13 of the functions too. Six it holds only because they are registered there; here the names of `HyperEvm`, `Mempool` or
`BuildBlockContext` stand in the body. Seven read or write `LtHash` or `LtHashes`, whose type row is a split between abci and evm. Every path up the call graph of these seven ends in a function whose
Location is `l1/src/evm/evm_db.rs` or `l1/src/evm/hash.rs` (`inventory.py --check` proves it), so they are kept here as probable. abci has to drop them, or show another use of the type.

## Corrections of the independent review

The review repeated the counts, the call targets and the data addresses with GNU objdump, a second ELF reader and a second registry reader; all agreed. It found wrong decisions:

- 22 functions were missing. Three have no window: `0x2334200`, `0x44ef480` (writers of `TransactionWire`) and `0x2336d60` (writer of `SignedAuthorizationWire`). The other 19 are registered under a library tag, which rule R1
  does not accept as an owner: the writers `0x2336270`, `0x5b69bb0`, `0x5b6c070`; ten field visitors whose only caller is a reader that names the wire type (`0x22dc560` and nine more); and six Vec visitors that pass the name and the
  fields of an evm type (`0x268d460` and five more). Their siblings were in the list already. `inventory.py --check` now looks for such functions.
- Five functions are out. `0x4325990` and `0x5adf1e0` write `AccessListItem` of alloy-eip2930. `0x29eed20`, `0x38ec5b0` and `0x38ec870` are drop glue; the node-runtime list decides equal bodies this way.
- `0x4210fa0` and `0x5acd160` are new undecided rows close to evm. `0x4326360` is a generic of revm, like its sibling `0x29837a0`.
- The second version (04c178cfb2) counted 616 functions.

## Corrections to the first version (dea13fe7ad)

- `0x38e06a0` and `0x38e2e10` were missing. They are the handlers of the read precompiles 0x802 and 0x810: the table at `0x646e4f8` has 21 handlers, not 19. They hold a Location of dex_registry and had
  no window, so the search left them out. The check now compares the list with every slot of the table.
- `0x2a1dd50`, `0x4fb7b60`, `0x4fb8990` are the three handlers of the action `evm_raw_tx`; the action-dispatch list counts them with a strong sign. They are out.
- The first version was measured in a checkout that held data windows of another worker which are not on main: 157 of the addresses that it called covered are not. The numbers below are those of main.
- Relocation fields (point 3) are measured now. The states of the three windows with another length are shown.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the owned functions again. [operands.py](operands.py) runs the
[five-component operand audit](../RE-001-node115-five-operand-audit/README.md) on this list: what does the compiled object behind a window hold at each data operand?

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 633 | 583 equal, 49 no verdict, 1 padding |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,036 | 912 in a registered data window, 124 not |
| `.data.rel.ro` addresses ([data.tsv](data.tsv)) | 360 | 283 in a registered data window, 77 not |
| `.data` addresses ([data.tsv](data.tsv)) | 19 | 8 in a registered data window, 11 not |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,195 | 20 without a window, 1,345 raw-equal, 828 relocation-qualified, 2 unmatched |
| Functions only taken by address | 17 | 14 raw-equal, 3 relocation-qualified |
| Imported functions | 6 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy`, `memmove`, `memset` |
| Relocation fields that do not hold the bytes of #115 ([fields.tsv](fields.tsv)) | 431 | in 32 windows, the ones equal outside relocation fields; every destination is read from #115, and 11 of them (`0x2334200`, `0x3f82fb0`, `0x5ead7f`, `0x5ead94`, `0x5ead9d`, `0x642d2f0`, `0x648d9b8`, `0x7d3586`, `0x93e278`, `0x93e28c`) lie in no window |
| Recorded relocation fields ([placed.tsv](placed.tsv)) | 16,553 | 16,551 sit on an operand of their type and reach a destination of the right kind; 29 of 613 windows have no relocation record |
| Calls and jumps through a register or a table | 1,088 | no static target; not resolved |
| Data operands of the matched windows ([findings.tsv.xz](findings.tsv.xz)) | 6,434 | 3 differs, 1,969 equal, 4,439 not recorded in the evidence, 23 only a path or line difference |
| Windows that carry the body of another window ([reuse.tsv](reuse.tsv)) | 32 | 2 a specific callee agrees; 2 a specific callee agrees, another differs; 18 a text or constant agrees; 10 no witness: only shape |

20 of the unwind rows that are not equal belong to functions without a matching body, 30 to functions with one: there a record of the compiled object is missing.
The two recorded fields that the rule refuses are `0x2336410`+273 and `0x44f1bd0`+273. The rule takes the capacity check before them for the bound of the jump table. The table has five entries, all five
reach instructions of the function, and the second reference to the same table at +296 passes.

Raw-equal is not proof of operand content: many of these windows got their relocation field values from the target. The operand rows say for which operands a compiled content was recorded and
compared. `not recorded in the evidence` means that no packet kept the compiled
content; it says nothing about equality. The three `differs` are jump tables at `0x5ea7d0` and `0x5ea7e4` whose recorded bytes are the zeros of an unlinked object, so no compiled table was compared.

## How a function is decided

[features.py](features.py), [rules.py](rules.py), [bodykeys.py](bodykeys.py) are the files of the staking inventory, unchanged; [scan.py](scan.py) differs in the cache path. [spec.py](spec.py) and the key
sets in [inventory.py](inventory.py) hold what is special to evm.

1. `evm` (R1, R5a): the derive or expecting text names only types of evm, all first-party Locations are in l1/src/evm/, or the body uses the names of one type together ([keys.tsv](keys.tsv)).
   The names of the wire types are also those of the public alloy types, so a key set without the derive text gives only a probable row (`ALLOY` in spec.py).
2. [decisions.tsv](decisions.tsv) holds the decisions made by reading, with rule and strength. The 21 read precompile handlers rest on their table at `0x646e4f8`, which only the provider loads.
3. `library` or a dependency owner (R2) for drop glue, writers of one key and generics of revm; foundation (R3) for generics of base.
4. A function registered under evm without a name of its own stays, as weak (R7). `undecided` otherwise, with what would decide it.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership. LtHash and LtHashes are a split row between abci and evm in the type table; see *Counted twice*.
- [effects.tsv](../RE-001-node115-ownership-rules/effects.tsv) lists only what touches five other components; [differences.tsv](differences.tsv) explains the functions on which it and this table differ.
- Not measured: which bytes the linker filled in the windows without a relocation record, targets of indirect calls, runtime behaviour.
- The owner and compare state are a snapshot (commit above). Other work lands windows; the tables change then. `contested.tsv` depends on the lists of other components, and the check only reports a change there.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/measure.py --write     # loads the registry; writes the function list first
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/operands.py --write    # loads the registry
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/inventory.py --check
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/measure.py --check
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/operands.py --check
python3 -B tools/run_tests.py --only tests/test_evm_binary_inventory_115.py
```

Output of the checks: [offline.log](offline.log). Its `view:` lines name the commit of main whose files the scripts read; a local wrapper took them from Git because the shared checkout was behind. New code is MIT.
