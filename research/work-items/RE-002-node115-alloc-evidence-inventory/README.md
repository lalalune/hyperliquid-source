# RE-002: which node #115 functions do panic Locations and callers tie to Rust alloc?

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation for the counts, inference for every owner. No window, owner or gate changes.
  `total_function_windows` stays null.

## Question

The identity gate needs an inventory of alloc functions that rests on data and callers, not on address. The earlier
[similarity inventory](../RE-002-node115-alloc-similarity-inventory/README.md) used code shape only. How far do the
panic `Location` records and the direct call graph of the target take an inventory, and how often are they right?

## Method

[inventory.py](inventory.py) reads the ELF statically:

1. 8,475 panic `Location` records in `.data.rel.ro` (file pointer from an `R_X86_64_RELATIVE` addend into `.rodata`,
   length, line, column). By file: 418 `library/alloc`, 385 `library/core`, 406 `library/std`, 94 std `/rust/deps`,
   5,101 vendored crates (`z_vendor`), 2,071 first-party.
2. 93,288 RIP-relative `lea` in `.text` point at a Location. They tie Locations to 31,420 of the 135,313 unwind ranges.
3. Direct calls (`e8 rel32`) to the start of an unwind range give the caller edges.
4. A range is registered when a window has its exact extent (118,471 ranges) and open when no window touches it.
   Registered ranges in a tier measure that tier: how many of them carry `dependency: rust-alloc`.

| Tier | Rule | Registered in tier | Of them rust-alloc | By bytes | Open | Open bytes | Open on the alloc work list |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| T1 | Locations only in `library/alloc` | 3,664 | 2,917 (79.6%) | 84.6% | 575 | 1,053,878 | 331 |
| T1b | `library/alloc` plus other std library Locations | 55 | 10 (18%) | 12.3% | 120 | 152,771 | 1 |
| T2 | no Location, every direct caller a registered rust-alloc window | 2,982 | 1,592 (53.4%) | 70.6% | 255 | 152,398 | 131 |
| X | `library/alloc` next to a crate or first-party Location | 78 | 0 | 0 | 151 | 1,076,094 | 7 |

The T1 precision does not fall with size: 1,742 of 2,250 registered bodies below 1,024 bytes, 1,096 of 1,331 from
1,024 to 4,095, and 79 of 83 from 4,096 bytes up are rust-alloc. In T2 most of the rest is `rust-core` (1,285): drop glue
called only from alloc code. The registered T1b bodies are mostly core (26 of 55).

Open T1 and T1b functions by their most frequent alloc Location file (full list in `snapshot.json`):
`btree/node.rs` 266 (573,162 bytes), `btree/map.rs` 238 (335,337), `btree/navigate.rs` 108 (205,153),
`vec_deque/mod.rs` 35 (39,422), `string.rs` 24 (38,082), `btree/map/entry.rs` 19 (11,660).

[open.tsv](open.tsv) lists every open function in a tier, with its alloc Location files, Location classes, number of
direct callers and whether it is on the rust-alloc work list. [offline.log](offline.log) is the raw run.

## Result

- Observation: the 9,380 registered rust-alloc ranges (6,060,617 bytes) are only partly reached by these rules: 2,917 are
  in T1, 1,592 in T2 and 10 in T1b, 4,519 in all (48%). More than half of the alloc code has no alloc Location and a
  caller outside registered alloc code.
- Inference: about 458 of the 575 open T1 functions and about 136 of the 255 open T2 functions are rust-alloc, if the
  registered precision carries over. Registered bodies were matched in batches of similar functions, so it may not.
- X-tier functions are not alloc by this evidence. They are first-party or crate functions with inlined alloc code;
  the largest (`0x54a9c70` 51,762 bytes, `0x54b66b0` 50,232, `0x2bdf8f0` 46,769) belong with their own code.
- T1 also holds large functions such as `0x55ea030` (40,220 bytes) that may be first-party code which inlines
  only alloc paths. A Location shows inlined code, not the outermost function.
- So neither rule gives a denominator. Together they suggest about 600 open alloc functions as a lower bound
  (inference). Of the 1,793 work-list functions, 463 are open with T1, T1b or T2 evidence and 7 are in X.

## Limits

- Only `lea` with REX.W 48 or 4c and only direct `e8` calls. Locations loaded through other forms and indirect calls
  are missed.
- Registered owners are judgements too; the precision measures agreement with the registry.
- The registry grows. A later run gives other counts; `--write` replaces `snapshot.json` and `open.tsv`.

## Reproduce

    python3 research/work-items/RE-002-node115-alloc-evidence-inventory/inventory.py --write
    python3 -m unittest tests.test_alloc_evidence_inventory_115

Needs NumPy. No network, no execution of the target.
