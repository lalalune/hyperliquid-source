RE-002: which node 115 functions do panic Locations and callers tie to Rust core and std?
=========================================================================================

- Component: rust-core and rust-std dependency code. Issue: 11390 (part of 3929).
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation for the counts, inference for every owner. No window, owner or gate change.
  total_function_windows stays null.

Question
--------

The core and std counterpart of [RE-002-node115-alloc-evidence-inventory](../RE-002-node115-alloc-evidence-inventory/README.md).
How far do panic Location records and direct calls take an inventory of core and std functions, and how often are they
right on the registered part?

Method
------

[core_std_inventory.py](core_std_inventory.py) reuses the ELF, Location, lea and call-edge reader of the alloc packet
(8,475 Locations, 93,288 Location leas, 135,313 unwind ranges). Per library L (core, std):

| Tier | Rule |
| --- | --- |
| T1 | every Location file referenced is library/L |
| T1b | library/L plus other standard library files only |
| T2 | no Location; every direct caller is a registered window tagged rust-L |
| X | library/L next to a vendored-crate or first-party Location |
| T2b (any) | no Location; every direct caller is a registered rust-alloc, rust-core or rust-std window, and not all one tag |

A range with both core and std Locations goes to the library it references more often (core on a tie), so every open
range is listed once. Registered ranges (a window with that exact extent) measure each tier. Open ranges are those
that no window touches. [snapshot.json](snapshot.json) has every count, [open.tsv](open.tsv) every open range,
[offline.log](offline.log) the raw run.

Result (registry at the time of the run)
-----------------------------------------

| Library | Tier | Registered | Of them rust-L | Open | Open bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| core | T1 | 1,121 | 949 (85%) | 207 | 159,756 |
| core | T1b | 91 | 68 | 73 | 102,963 |
| core | T2 | 2,505 | 2,202 (88%) | 87 | 43,888 |
| core | X | 87 | 3 | 49 | 154,563 |
| std | T1 | 657 | 435 (66%) | 263 | 382,113 |
| std | T1b | 20 | 4 | 12 | 28,213 |
| std | T2 | 312 | 173 (55%) | 24 | 6,930 |
| std | X | 493 | 99 | 363 | 1,977,398 |
| any | T2b | 265 | 137 core, 92 alloc, 13 std | 80 | 35,743 |

- Observation: the rules reach 3,222 of the 18,341 registered rust-core ranges and 711 of the 1,267 registered rust-std
  ranges. Most core code (drop glue, trait impls) has no core Location and a caller outside registered core code.
- Observation: in core T1, precision holds across sizes (from 1,024 bytes: 756 of 806 registered are rust-core). The
  open core T1 and T1b ranges are led by iter/adapters/enumerate.rs (141 ranges, 89,982 bytes), iter/traits/accum.rs
  (54, 99,382) and fmt/builders.rs (46, 22,408).
- Observation: sync/once.rs does not mark std code at size. Of the registered ranges whose first std Location file is
  sync/once.rs, 87 of 89 from 1,024 bytes up are first-party; below 1,024 bytes, 274 of 450 are rust-std and 151 first-party.
- Inference: the 148 open std T1/T1b ranges led by sync/once.rs from 1,024 bytes up (310,196 bytes) are mostly
  first-party lazy initialisers that inline Once, not std. They belong to the components whose data they build, so the
  std/sync/once.rs line of the module issue (269 functions, 358,261 bytes) mostly overstates std work.
- Inference: if registered precision carries over, about 175 of the 207 open core T1 ranges and about 76 of the 87
  open core T2 ranges are rust-core. Registered bodies were matched in batches of similar functions, so it may not.
- X ranges are not library code by this evidence: functions of a crate or of the node that inline core or std paths.

Limits
------

- Only lea with REX.W 48 or 4c and direct e8 calls. Other Location loads and indirect calls are missed.
- Registered owners are judgements too; precision measures agreement with the registry.
- The registry grows; --write replaces snapshot.json and open.tsv.

Reproduce
---------

    python3 research/work-items/RE-002-node115-core-std-evidence-inventory/core_std_inventory.py --write
    python3 -m unittest tests.test_core_std_evidence_inventory_115

Needs NumPy. No network, no execution of the target.
