# RE-002: owner corrections, wave 3: the four held windows whose function item a rebuild names

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: owner correction of already registered windows. No new window, no byte or body change, no gate change.
  These 4 windows (1,764 bytes) were already registered and stay counted; only their dependency tag is added.

## Rule

The rule of [wave 2](../RE-002-node115-alloc-owner-corrections-2/README.md): a window belongs to the crate that defines
the function item its rebuilt body instantiates. Wave 2 held five windows because their evidence named no function item.
This wave names it for four of them.

## Corrections ([owners.json](owners.json), [offline.log](offline.log))

| Window | Bytes | Lane | Function item | Proof |
| --- | ---: | --- | --- | --- |
| `0x3da3970` | 308 | bridge | `<alloc::vec::Vec<T, A> as Drop>::drop` | [symbols.txt](symbols.txt), from the batch-23 rebuild |
| `0x3da77d0` | 292 | bridge | `<alloc::vec::Vec<T, A> as Drop>::drop` | [symbols.txt](symbols.txt), from the batch-23 rebuild |
| `0x4557cc0` | 739 | bridge | `VecDeque::binary_search_by` | [symbols.txt](symbols.txt), from the batch-21 rebuild |
| `0x451db50` | 425 | l1-shared | `BTreeSet::from_iter` | the RE-010 signature-votes verify.py selects this body by the symbol parts `BTreeSet` and `9from_iter` |

[symbols.py](symbols.py) reruns the unchanged `verify.py` of
[bridge batch 23](../RE-011-node115-bridge-identity-batch-23/README.md) and
[bridge batch 21](../RE-011-node115-bridge-identity-batch-21/README.md) with one injected line that records which compiled
symbol each accepted body came from. Those scripts reach the three windows by walking calls from `small_map` roots, so
their records hold only prose labels. Every build of batch 23 pairs `0x3da3970` and `0x3da77d0` with a
`Vec<T, A> as Drop>::drop` symbol (the hash differs per feature build, the function item does not), and batch 21 pairs
`0x4557cc0` with `VecDeque::binary_search_by`. The comparisons of both batch scripts passed in the same run; the log
keeps their summary lines.

[correct.py](correct.py) is the wave 2 script unchanged: it only adds the `dependency` tag, refuses a window that
already has another library owner, and checks that every quote and address appears in the proof file. The first check
in the log fails before `--apply`, as expected; the run after it reports 0 changes.

## Held

`0x2706500` (abci, 839 bytes) stays held: its evidence records `vec::IntoIter::try_fold`, but the abci batch-fold
packet asserts it first-party in its test. That is for the abci lane to settle.

## Unknowns

- The three bridge bodies inline the drop or comparison of bridge row types. Under the rule the owner is still the
  library; `component` keeps the lane that registered them and the labels are left as written.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-owner-corrections-3/symbols.py
python3 research/work-items/RE-002-node115-alloc-owner-corrections-3/correct.py
python3 tools/run_tests.py --only tests/test_alloc_owner_corrections_3_115.py
```

`symbols.py` needs the Rust 1.95.0 toolchain and the vendored crates of the two batch packets (it ran offline here).
