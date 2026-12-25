# RE-006 #3915: closed function list of the order book in node #115, and what evidence is missing

- Component: `orderbook` (issue #3915). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The binary is
  read as data and never run. Built on main 818f520aaf.
- Question: which functions make up the order book, so that `total_function_windows` is a count from rules?
- Claim status: extents, calls, references and Locations are observations. Owners of set M are inferences from a named
  basis. No window or gate changes.
- Method: the graph and set names of
  [RE-004 fees function inventory](../RE-004-node115-fees-function-inventory/README.md). In addition every other function
  of the binary that has no equal reviewed window gets a row that says why it is not counted.

## Rules

Functions are the 135,313 complete `.text` FDEs. A caller is a direct call or jump, a call through a GOT slot, an address
reference, or a function that references a vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Reviewed window with component `orderbook` and no `dependency` tag. |
| P | As A, but the window is an attempt whose rebuilt body has another length (`extent-mismatch`). |
| B | No reviewed window. It names a file under `l1/src/book/` or `l1/src/slab/`, or calls a function that does. |
| M | No reviewed window. Read by hand: [groups.py](groups.py) gives owner, basis and reason (four rows come from `read.tsv` of the ownership packet). |
| C | No reviewed window, no panic Location, and every caller is counted (repeated until nothing is added). |

## Result

[inventory.tsv](inventory.tsv) has the counted functions, [others.tsv](others.tsv) the rest,
[summary.json](summary.json) the totals.

| Set | Functions | Bytes |
| --- | ---: | ---: |
| A | 1,672 | 2,099,626 |
| P | 17 | 80,939 |
| B | 22 | 203,340 |
| M | 94 | 176,515 |
| C | 2 | 1,795 |
| **Counted** | **1,807** | **2,562,215** |

The other 1,309 functions without an equal window:

| Why not counted | Functions | Bytes |
| --- | ---: | ---: |
| no call from or to a counted function | 1,113 | 3,342,994 |
| read by hand, other owner | 94 | 316,892 |
| other owner in the [ownership inventory](../RE-006-i3915-orderbook-ownership-inventory/README.md) | 77 | 676,053 |
| registered under another component with another length | 25 | 60,412 |
| open | 0 | 0 |

The 71 rows that the ownership inventory left open are settled here: read by hand, or registered since by others.
`total_function_windows` for orderbook is therefore 1,807. Two map decoders that groups.py assigns to the order book
(0x5970100, 0x597dba0) are since registered as `foundation` and follow the registry.

## What is missing

[closing.py](closing.py) counts the evidence of the 1,807 functions per kind. Output: [closing.json](closing.json),
[missing-calls.tsv](missing-calls.tsv) and [missing-data.tsv](missing-data.tsv).

| Evidence | Done | Missing |
| --- | ---: | ---: |
| Function list, every row with an owner | 1,807 | 0 |
| Body equal, at least outside relocation fields | 1,668 (2,095,115 B) | 139 (467,100 B) |
| Body raw equal | 729 (1,002,506 B) | 1,078 (1,559,709 B) |
| Distinct call targets with an equal body | 4,178 | 107 (83 counted, 24 of other owners) |
| `.rodata` addresses covered by a data window | 1,792 | 68 |
| `.data.rel.ro` addresses covered | 732 | 49 |
| `.data` addresses covered | 0 | 6 |
| `.got` slots covered | 0 | 189 |
| Call frame record covered | 1,372 | 435 |
| Exception table covered | 531 | 282 |

By bytes the largest gap is the 139 bodies: 135 without an equal window (P, B, M, C) and four A windows that are
registered as candidates of equal length and still differ outside relocation fields (0x5187640, 0x5187ac0, 0x51f8a10 and
0x58eeb20). The four matching loops (0x5901dd0, 0x5909b30, 0x5905cf0, 0x590da50) with their inlined forms 0x23ebea0 and
0x23f0a80 are 102,460 B of it. By count the largest gap is the raw comparison: 939 bodies are equal only outside
relocation fields.

## Checks

[verify.py](verify.py) reads the binary, not the registry: every row is a complete FDE, no function is in both tables, B and
C rows fit their rules, every basis token of groups.py holds for every start of its group, and no `no-relation` row
calls or is called by a counted function. Five altered inputs are rejected: a shifted extent, an unrelated function as B, a
C row whose caller is removed, a wrong basis, and a counted function marked as unrelated.

[offline.log](offline.log) has the commands and their output.

## Limits

- The no-relation rule can miss order book code. Applied to reviewed functions, it leaves out 482 order book functions among
  128,500 functions (0.38 %). At that rate about four of the 1,113 rows would be order book code.
- Set A takes the owner of the registry as it stands. The four candidates above are in A.
- The bases of set M show which code a function calls or serves, not its original file.
- "Covered" means that a registered data window contains the address. This packet does not compare the data again.
- The table counts no behaviour evidence. `closing.py` reads the live registry and moves with it; the inventory is a snapshot.
  After owner moves, rerun `inventory.py --write` and change `research/progress.json` in the same commit.

## Reproduce

    P=research/work-items/RE-006-i3915-orderbook-function-inventory
    python3 $P/inventory.py --write
    python3 $P/verify.py
    python3 $P/closing.py --write
    python3 tools/run_tests.py --only tests/test_orderbook_function_inventory_115.py

Next question: which source form gives the two-part copy of the insert result in 0x5187640 and 0x5187ac0?
