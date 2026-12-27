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
| **Owned** | **617** | **1,122,213** |
| of these, proved by a type, key set or Location (strong) | 290 | 755,963 |
| probable | 210 | 255,328 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 117 | 110,922 |
| Registered under evm on main, without a dependency tag | 611 | 1,067,038 |

589 of them are raw-equal, 13 are equal outside relocation fields, 15 have no window that matches.
[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 6,514 functions examined.

**Owned, not matched** ([open.tsv](open.tsv)):

| Function | Bytes | What it is |
| --- | ---: | --- |
| `0x29a6b90` | 12,999 | its only Locations are in l1/src/evm/hyper_evm.rs |
| `0x547e630` | 5,034 | one read-only EVM call |
| `0x38bf120` | 4,908 | CoreWriter action parser |
| `0x434bda0` | 4,678 | system contract step of an EVM block |
| `0x38e93e0` | 4,564 | read precompile handler |
| `0x38e81a0` | 3,222 | read precompile handler |
| `0x38e5070` | 3,205 | read precompile handler |
| `0x38e1760` | 3,125 | read precompile handler |
| `0x433dc40` | 2,908 | block environment of the EVM chain |
| `0x38e23a0` | 2,666 | read precompile handler |
| `0x38e6d40` | 2,479 | read precompile handler |
| `0x433bcf0` | 2,265 | storage load of the EVM database |
| `0x38e5d00` | 1,964 | read precompile handler; registered as extent-mismatch, compiled 1,974 B |
| `0x38e1060` | 1,782 | read precompile handler; registered as extent-mismatch, compiled 1,806 B |
| `0x38e41f0` | 1,676 | read precompile handler; registered as extent-mismatch, compiled 1,708 B |

The registry load leaves rows out whose extent differs from the frame record, so the three extent mismatches appear in the tables as `none`.

**Owner moves proposed** ([moves.tsv](moves.tsv)): 71. None is made here. 31 in and 33 out may be made; 0 in and 7 out touch action-wire and
need a yes. A weak row never changes an owner.

**Not counted, but close to evm:** 63 undecided functions (`summary.json`). The ones that matter for the count:
the block builders `0x5601e50`, `0x5605ee0` (Locations of hyper_evm.rs and of exchange/end_block.rs) and `0x2c71eb0`, `0x5486720`, `0x54897e0` (also exchange.rs);
the transaction loops `0x29a1290`, `0x4345480`, `0x433e7a0` (revm code with node code inlined); and `0x42100c0`, `0x4344040`, `0x38c0510`, which only evm steps
call. `0x22d9070`, `0x2962aa0`, `0x296e2b0`, `0x29837a0`, `0x4e33680`, `0x5441fe0`, `0x2668a20` are generics of revm (R2): they need windows, but under foundation/vendored-crates.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the owned functions again. [operands.py](operands.py) runs the
[five-component operand audit](../RE-001-node115-five-operand-audit/README.md) on this list: what does the compiled object behind a window hold at each data operand?

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 617 | 569 equal, 47 no verdict, 1 padding |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,029 | 1,003 in a registered data window, 26 not |
| `.data.rel.ro` addresses ([data.tsv](data.tsv)) | 354 | 335 in a registered data window, 19 not |
| `.data` addresses ([data.tsv](data.tsv)) | 19 | 16 in a registered data window, 3 not |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,167 | 21 without a window, 1,329 raw-equal, 815 relocation-qualified, 2 unmatched |
| Functions only taken by address | 17 | 14 raw-equal, 3 relocation-qualified |
| Imported functions | 6 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy`, `memmove`, `memset` |
| Calls and jumps through a register or a table | 1,073 | no static target; not resolved |
| Data operands of the matched windows ([findings.tsv.xz](findings.tsv.xz)) | 6,402 | 3 differs, 1,957 equal, 4,419 not recorded in the evidence, 23 only a path or line difference |
| Windows that carry the body of another window ([reuse.tsv](reuse.tsv)) | 34 | 2 a specific callee agrees; 4 a specific callee agrees, another differs; 18 a text or constant agrees; 10 no witness: only shape |

Raw-equal is not proof of operand content: many of these windows got their relocation field values from the target. The operand rows say for which operands a compiled content was recorded and
compared. `not recorded in the evidence` means that no packet kept the compiled
content; it says nothing about equality. The three `differs` are jump tables at `0x5ea7d0` and `0x5ea7e4` whose recorded bytes are the zeros of an unlinked object, so no compiled table was compared.

## How a function is decided

[features.py](features.py), [rules.py](rules.py), [bodykeys.py](bodykeys.py) are the files of the staking inventory, unchanged; [scan.py](scan.py) differs in the cache path. [spec.py](spec.py) and the key
sets in [inventory.py](inventory.py) hold what is special to evm.

1. `evm` (R1, R5a): the derive or expecting text names only types of evm, all first-party Locations are in l1/src/evm/, or the body uses the names of one type together ([keys.tsv](keys.tsv)).
   The names of the wire types are also those of the public alloy types, so a key set without the derive text gives only a probable row (`ALLOY` in spec.py).
2. [decisions.tsv](decisions.tsv) holds the decisions made by reading, with rule and strength. The 19 read precompile handlers rest on their table at `0x646e4f8`, which only the provider loads.
3. `library` or a dependency owner (R2) for drop glue, writers of one key and generics of revm; foundation (R3) for generics of base.
4. A function registered under evm without a name of its own stays, as weak (R7). `undecided` otherwise, with what would decide it.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership. LtHash and LtHashes are a split row between abci and evm in the type table; their readers under evm are counted as weak.
- [effects.tsv](../RE-001-node115-ownership-rules/effects.tsv) lists only what touches five other components; [differences.tsv](differences.tsv) explains the functions on which it and this table differ.
- Not measured: that each placed relocation field sits on an operand of its type (the relocation engine has not been run for this list), targets of indirect calls, runtime behaviour.
- The owner and compare state are those of the registry on 2026-12-26. Other work lands windows; the tables change then.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/inventory.py --write   # loads the registry
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/measure.py --write     # loads the registry
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/operands.py --write    # loads the registry
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/inventory.py --check
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/measure.py --check
python3 -B research/work-items/RE-011-node115-evm-binary-inventory/operands.py --check
python3 -B tools/run_tests.py --only tests/test_evm_binary_inventory_115.py
```

Output of the checks: [offline.log](offline.log). New code is MIT.
