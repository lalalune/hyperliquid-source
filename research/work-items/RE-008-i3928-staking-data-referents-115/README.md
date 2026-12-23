# RE-008 #3928 / #11363: data referents of the staking function inventory

- Component: `staking`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (rip-relative operands decoded from #115 by the RE-001 function-owners decoder, joined with
  the data-window registry). Partial: no data byte is compared here and no gate changes.

## Question

Identity for staking needs the data its functions read, not only their code. Which addresses outside `.text` do the
697 counted rows of RE-008-i3928-staking-function-inventory-115 reference, which of them a registered data window
covers, and do the covering windows carry the owner of the code that uses them?

## Method

[census.py](census.py) takes every `lea`, memory and branch operand with a rip-relative target outside `.text` from the
decoder features of every #115 function, keeps the targets that a counted staking row references, and looks each up in
`research/data-windows.json` and its shards (windows do not overlap, so one bisect finds the cover). A referent is
*staking-only* when no other #115 function references it. The reverse pass takes every data window registered as
staking and lists the functions that reference an address inside it.

## Result (after RE-008-i3928-staking-table-owners; [offline.log](offline.log), [summary.json](summary.json))

| Section | Referents | Covered | Staking-only | Staking-only covered (all by staking windows) |
| --- | ---: | ---: | ---: | ---: |
| `.rodata` | 1,012 | 461 | 740 | 422 |
| `.data.rel.ro` | 237 | 79 | 98 | 21 |
| `.got` | 111 | 0 | 58 | 0 |
| `.data` | 4 | 0 | 0 | 0 |
| **total** | **1,364** | **540** | **896** | **443** |

Before the table-owner move the same census found 8 staking-only referents inside 4 foundation windows (the jump tables
and literals of the PendingWithdrawals readers 0x1b9b820 and 0x4936050) and 208 staking data windows (13,297 B) that no
counted staking row references. RE-008-i3928-staking-table-owners re-pointed those 4 and 61 of the 208 (consumers moved
to action-wire by b7c336cb98).

Reverse pass now: 413 staking data windows (134,927 B); 266 (130,231 B) are referenced by a counted staking row and 147
(4,696 B) only by other code ([staking-windows.tsv](staking-windows.tsv)):

- 146 `node115-staking-expected-*` windows in `.data.rel.ro` (serde `Expected` trait objects, type-based): 136 are
  referenced only by functions registered as foundation, 7 only by staking-registered functions that carry the
  `vendored-crates` dependency tag (serde_json `deserialize_struct` for PendingWithdrawals and Staking, exact copies of
  the buffered-profile reader), which the inventory leaves out by rule, and 3 only by functions no code window
  covers.
- 1 `node115-vaults-literal-5d4c4d`, referenced only by 0x1ea05e0 (the vendored serde_json PendingWithdrawals reader).

Owner of the `Expected` objects (inference from labels, not a byte check): each is the `Expected` vtable of the
derive-generated visitor of a staking type (`Vote`, `ValidatorState`, `StakingLinkTracker`, `EpochState`,
`Proposal`, `StakingLink::Requested`, `CValidatorProfile`, `RetiredSigner`, ...). Of the 658 references into the 136
foundation-used ones, 651 come from code windows tagged `vendored-crates` (serde_json / serde_core deserializer
monomorphisations for those types, 629 of them `serde_core`), 6 from foundation "JSON struct reader" windows without a dependency
tag and 1 from a window with an empty label. That matches the owner-review rule "derive-generated serde impl/visitor of a first-party type",
so they stay staking; the generic readers keep their dependency tag. 453 staking-only referents have no data window yet (318 `.rodata`, 77 `.data.rel.ro`, 58
`.got`; referents.tsv rows with staking_only 1 and an empty window column). They are the data-window work list for
staking.

## Replay

```
python3 research/work-items/RE-008-i3928-staking-data-referents-115/census.py
python3 tools/run_tests.py --only tests/test_staking_data_referents_115.py
```
