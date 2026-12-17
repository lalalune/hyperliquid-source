# RE-002: owner hints for large node #115 functions that carry only standard-library panic Locations

- Component: rust-alloc dependency code (owner triage). Issue: #11390 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation for every count; inference for every owner hint. No window, owner, label or gate changes.

## Question

Issue #11390 asks to move first-party code out of the library lanes, starting with large uncompared functions that
name only standard-library files in their panic Locations (for example `0x54a9c70`, `0x55ea030`). Does the target
give a usable signal for which of them are first-party, and how reliable is it?

## Method

[hints.py](hints.py) reads the ELF statically and reuses the Location and call scanners of the
[alloc evidence inventory](../RE-002-node115-alloc-evidence-inventory/README.md):

1. Population: every `.eh_frame` `.text` range of at least 4,096 bytes whose RIP-relative `lea`s reach panic
   Locations, all of them in `library/alloc`, `library/core`, `library/std` or the std `/rust/deps` crates.
2. Callees: direct calls (`e8 rel32`) to other range starts. A callee owner is the dependency tag of a registered
   window with that exact extent, else its first-party component.
3. Classes: `library-shaped` (at most 2 callees, none first-party or vendored-crate), `calls-non-library` (at least one
   callee is a registered first-party or vendored-crate window; the hint is the most frequent such owner),
   `unresolved` (the rest).
4. Calibration: registered ranges of the same population, counted by their own owner per class.

## Result ([offline.log](offline.log), [summary.json](summary.json), [hints.tsv](hints.tsv))

Open functions at the 4,096-byte threshold: 44 (289,310 bytes). `0x54a9c70` is not among them because a registered
window already touches it.

| Class | Open functions | Open bytes | Registered, 4,096 B and up | Registered, 1,024 B and up |
| --- | ---: | ---: | --- | --- |
| library-shaped | 9 | 45,783 | 70 alloc, 1 core, 1 std, 1 first-party | 971 alloc, 180 core, 17 std, 26 first-party, 10 other dependency |
| calls-non-library | 31 | 222,740 | 7 alloc, 4 other dependency, 0 first-party | 31 alloc, 6 core, 3 std, 14 first-party, 34 other dependency |
| unresolved | 4 | 20,787 | 2 alloc, 2 core, 7 std | 219 alloc, 723 core, 36 std, 62 first-party, 11 other dependency |

Observations:

- `library-shaped` is a strong library signal: 97% of registered functions of that shape at 1,024 bytes and up
  (1,168 of 1,204) are rust-alloc, rust-core or rust-std. The 9 open ones (BTree node bodies such as `0x1cb18b0`,
  `0x34b9ef0`, `0x4c4b110`, 5,408 bytes each) stay in the library lanes.
- Calling first-party code is **not** evidence of first-party ownership. Of 88 registered `calls-non-library`
  functions at 1,024 bytes and up only 14 are first-party; 40 are standard library (generic code that calls the drop,
  clone or comparison of a first-party type) and 34 are vendored crates. The owner hint names whose code is called,
  not who owns the caller.
- The premise that large library-located functions are mostly first-party is not supported by the registered sample:
  at 4,096 bytes and up, 1 of 95 registered such functions is first-party.

Inferences from reading the callee lists (not measured):

- `0x4e41510` (14,054 bytes, `navigate.rs`) calls 13 `L1Map` `PartialEq::eq` windows of l1-shared and BTree search.
  It looks like a derived `PartialEq` of an l1-shared state struct with inlined `BTreeMap` comparison; owner
  l1-shared is likely but unproven.
- `0x2a07040` (10,343 bytes) calls revm drops (`Account`, `TxEnvBuilder`, `ExecutionResult`) and serde_json; it is
  EVM execution code, not alloc.
- `0x55ea030` (40,220 bytes, `btree/map.rs`) has 286 distinct callees across alloc, core, node-runtime and vendored
  crates. Its owner stays open.

## Unknowns

- The registered sample is biased towards code that was easy to rebuild, which favours small library generics.
- Callee owners inherit any error in the registry. Generic library bodies registered as first-party code (for example
  the bridge `VecDeque::binary_search_by` windows `0x4556720` and `0x4557490`) count as first-party callees here.
  They were not re-checked.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-large-owner-hints/hints.py
python3 tools/run_tests.py --only tests/test_alloc_large_owner_hints_115.py
```

The first command compares a fresh run with `summary.json` and `hints.tsv`. Both reflect the registry at the commit in
`offline.log`; later registrations change the open set and the calibration, which is expected.
