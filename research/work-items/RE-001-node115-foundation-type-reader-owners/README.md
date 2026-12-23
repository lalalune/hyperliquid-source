# RE-001: give 467 derived struct readers registered under foundation to the owners of their types

- Component: `foundation` (issue #3906), with the owner tables of #11362.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses. The binary is read as data and never run.
- Claim status: ownership correction. No bytes are newly compared, no window is added or withdrawn, and no gate changes.
  Ids, extents, sources and evidence of the moved windows are unchanged; only `component` and `label` change.

## Why

[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) lists 490 windows as
`window has no real owner yet`: placeholders registered under foundation with labels such as
"MessagePack struct reader (0x17fcec0)". They come from four RE-002 packets (`elf-rmp-action-readers`,
`elf-rmp-struct-readers`, `elf-json-struct-readers`, `elf-rmp-message-readers`). Each is a serde-derived reader of a
first-party type (`VoteGlobalAction`, `Hip3Limits`, `FeeTiers`, ...). Derived code belongs to the owner of the type,
so the first-party credit of foundation counted 1.6 MB that is not `base` code.

## What was checked

`verify.py` takes the 490 rows (frozen in [placeholders.tsv](placeholders.tsv), copied from `proposed-moves.tsv`) and, for each:

1. finds the window in the current registry and requires it to be under foundation (or already under the proposed owner),
   with no dependency tag and the same start;
2. disassembles the window bytes in the target with capstone, follows every RIP-relative `lea` into `.data.rel.ro`,
   resolves the `&str` pointer through the `R_X86_64_RELATIVE` relocations, and keeps the serde derive strings
   `<kind> T with N elements`;
3. moves the window only when the code names exactly one type, that type is the one in the owner table, and the table
   basis is `reviewed` (registered `expecting` windows of that component) or `file` (the source file of the type);
4. keeps the window in foundation when the review of #11362 (`move-review.tsv`) found the type table wrong for that type:
   `Mempool` (an l1 EVM mempool, not `node/src/consensus/mempool.rs`) and `ErrDurGuard` (decoded from l1 `Exchange`
   and `Oracle`).

## Result

| Rows | Count |
| --- | ---: |
| Placeholders listed | 490 |
| Code names exactly the listed type; owner verified | 482 |
| of these already moved by earlier commits (evm-rpc 6, dex-registry 5, evm 4) | 15 |
| **moved here** ([moved.tsv](moved.tsv)) | **467 windows, 1,636,146 bytes, 60 types** |
| Kept in foundation: type table rejected in review (`Mempool` 3, `ErrDurGuard` 5) | 8 |

| New component | Windows | Bytes | Types |
| --- | ---: | ---: | ---: |
| action-wire | 197 | 649,027 | 4 |
| exchange | 44 | 205,590 | 8 |
| risk | 36 | 136,233 | 7 |
| node-runtime | 32 | 98,655 | 7 |
| fees | 24 | 97,691 | 5 |
| l1-shared | 20 | 89,448 | 4 |
| bridge | 20 | 86,902 | 4 |
| vaults | 16 | 64,512 | 3 |
| orderbook | 26 | 58,495 | 3 |
| assets | 13 | 56,892 | 2 |
| staking | 21 | 47,523 | 7 |
| evm | 3 | 14,589 | 1 |
| transport | 5 | 20,204 | 2 |
| consensus | 7 | 7,436 | 2 |
| dex-registry | 3 | 2,949 | 1 |

Labels now name the type, e.g. `JSON struct reader of VoteGlobalAction (0x1df6130)`.

## Limits

- The owner of a type is an inference: `reviewed` trusts the component under which the `expecting` functions of that
  type are registered. #11362 scores this rule at 401/415 against first-party labels. A wrong type owner moves all
  readers of that type together; [review.tsv](review.tsv) lists type and owner per window, so a correction is one filter.
- The derived visitor is inlined into a serde generic. This packet follows the convention of #11362 (derived code
  belongs to the owner of the type); it does not settle the separate question of dependency-tagged decoders.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py
python3 research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py --apply
python3 tools/run_tests.py --only tests/test_foundation_type_reader_owners_115.py
```

The first command writes review.tsv and summary.json; the second rewrites the shard and moved.tsv (done once, against
the registry of main). [offline.log](offline.log) is the raw run: dry run on the registry of main, the move, and the
run after it.

## #17906 replay after the EvmContract move

The JSON readers at 0x1f32ee0 and 0x403b210 already belonged to evm when
this review ran. Neither is in the 467 rows moved here. The subsequent
[owner ledger](../RE-001-node115-function-owners/moved-windows.tsv) assigns
both to assets. Replaying the live owners directly skipped both type checks.

For these two untagged assets rows, the replay checks the exact extent and
body digest against #115, then uses the ledger to recover the historical
owner in a copy. Both still name only EvmContract. The apply step skips
those copies. The live owners remain assets. The [offline replay](replay-17906.log)
reproduced all 490 rows and the original summary byte for byte. The tests
also exercise changed extents, hashes, owners, IDs and dependency tags.
