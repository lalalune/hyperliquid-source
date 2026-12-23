# RE-007 · Partial: mempool row readers 0x58c4c20 and 0x58c5390

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: why do the readers of `Vec<(Time, TransactionSigned)>` (the values of the mempool map) that the
[EVM checkpoint harness](../RE-008-alt-state-type-decoders/README.md) emits differ from #115 by one pointer adjustment?

## Result

**2 functions, 1,471 bytes are equal to #115 outside relocation fields** (1,359 bytes are equal with them). Neither was
registered before. See [census.json](census.json) and [bodies.bin](bodies.bin).

| extent | bytes | body |
| --- | ---: | --- |
| 0x58c4c20 | 738 | serde_core's `VecVisitor::visit_seq` over the bytes of a binary field, rows `(Time, TransactionSigned)` |
| 0x58c5390 | 733 | the same visitor over an rmp array |

## Cause

On an error the reader drops the rows already read. The target passes `row + 0x10`, the transaction, to the drop
0x23001a0. The harness passed `row` to a drop of the whole pair, into which the transaction's drop had been merged,
because the pair was its only user. A second user of the transaction's drop keeps it separate; the pair's drop is then a
pointer adjustment that is inlined into the loop.

[roots.patch](roots.patch) adds two decoded types to the harness: `TransactionSigned` and `Vec<TransactionSigned>`.
Nothing else is changed.

## Controls

* The vector is the deciding root: with it both bodies match at 4, 8, 12, 16, 24, 32 and 64 codegen units; without it (only
  `TransactionSigned`, or `Option<TransactionSigned>` with a second vector of pairs) neither matches. At 1 unit neither matches.
* With the harness feature `json` neither matches.
* Overlap, corruption and boundary checks as in the shared JSON census: registered extents are refused, one unmasked byte of
  every body is flipped and must be detected, extents are complete `.eh_frame` ranges.
* Two separate builds reproduce both bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal bytes outside relocation fields and equal referents for the masked ones, as checked by the census.
* Inferred: the names. That #115 drops `TransactionSigned` outside the pair is visible in the calls to 0x23001a0; that it
  *decodes a* `Vec<TransactionSigned>` is only one way to get there and is not claimed.
* Still open: four sibling readers, 0x2679fa0 and 0x389fb50 (717 bytes), 0x267b330 and 0x38b2070 (738 bytes). Their loop is
  like the ones here, but their landing pad calls the merged pair drop 0x26b5d10. None of the builds above has both forms in
  one function.
* The same build also equals the mempool map's drop at 0x247ed90 and 0x524b5d0. Another worker had claimed those, so they
  are only listed in `plan.json`.
* Attribution: `foundation`, dependency `vendored-crates`; this is serde_core code, no EVM function is credited.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-007-mempool-row-readers-58c4c20
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked
python3 -B $p/census.py --verify --rebuild $d/t/x86_64-unknown-linux-gnu/release/deps
python3 tools/run_tests.py --only tests/test_node115_mempool_row_readers_58c4c20.py
```

Static analysis only; the captured node was never executed.
