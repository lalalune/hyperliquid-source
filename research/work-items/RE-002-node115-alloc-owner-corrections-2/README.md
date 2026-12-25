# RE-002: owner corrections, wave 2: library generics with inlined first-party closures

- Component: rust-alloc and rust-core dependency code. Issue: #11390 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: owner correction of already registered windows. No new window, no byte or body change, no gate change.
  These 18 windows (10,821 bytes) were already registered and stay counted; only their dependency tag changes.
  A nineteenth correction, `0x5863ab0`, was withdrawn (below).

## Rule

A window belongs to the crate that defines the function item its rebuilt body instantiates, as the window evidence
records it (a mangled symbol or a function name). Closures, comparison functions and callee types that the compiler
inlined into a library generic do not change the owner. This is the rule already applied to 38 registered rust-alloc
windows with inlined crate closures, and it settles 15 of the 21 windows that
[wave 1](../RE-002-node115-alloc-owner-corrections/README.md) held; three more bridge `binary_search_by` windows were
found while reviewing them. It also follows the project rule that standard
library code instantiated for crate types carries its dependency tag and is not first-party credit.

## Corrections ([owners.json](owners.json), [offline.log](offline.log))

| Function item | Windows | Bytes | Was | Now |
| --- | ---: | ---: | --- | --- |
| `alloc::vec::Vec::dedup_by` | 4 | 1,553 | consensus | rust-alloc |
| `BTreeSet::from_iter` | 3 | 1,255 | consensus, bridge | rust-alloc |
| `alloc::vec::in_place_collect::from_iter_in_place` | 1 | 777 | consensus | rust-alloc |
| `Vec::from_iter` (`SpecFromIterNested`, `SpecFromIter`) | 4 | 4,403 | consensus, bridge | rust-alloc |
| `VecDeque::partition_point` | 1 | 250 | bridge | rust-alloc |
| `btree_map::ExtractIf::next` | 2 | 1,060 | bridge | rust-alloc |
| `VecDeque::binary_search_by` | 2 | 1,109 | bridge | rust-alloc |
| `slice::binary_search_by` | 1 | 414 | bridge | rust-core |

`component` keeps the lane that registered the window; [correct.py](correct.py) (a copy of the wave 1 script) only
adds the `dependency` tag, refuses a window that already has another library owner, and checks that every quote and
address appears in the window evidence.

## Held

`0x3da3970` and `0x3da77d0` (bridge, "Release a vector of ... rows"), `0x4557cc0` (bridge, "Find a vote row by key")
and `0x451db50` (l1-shared, `BTreeSet<Address>` from_iter): their evidence does not name the compiled function item,
so the rule cannot be applied from the record. `0x2706500` (abci, 839 bytes) records `vec::IntoIter::try_fold`, but
the abci batch-fold packet asserts it first-party in its test; the owner is disputed and left to the abci lane.

## Withdrawn

`0x5863ab0` (1,455 bytes, `vec::IntoIter::fold`) was tagged rust-alloc here. Commit d0a8b990f2 removed the tag:
[RE-010 action-dispatch function inventory](../RE-010-node115-action-dispatch-function-inventory/README.md) counts the
window as first-party, like its untagged central copy `0x27048a0`. The two packets apply different owner rules to a
library generic with a large first-party closure. That is not settled here and is left to the action-dispatch lane;
the tag is not restored. correct.py checks that the row keeps its id, extent and component without a dependency tag.

## Unknowns

- Several bodies carry substantial first-party closures: the four `dedup_by` bodies (keep the last of equal entries),
  the withdrawn `0x5863ab0` and `0x5b7bc60` (1,918 bytes, `from_iter` with a firewall filter). Under the rule the
  owner is still the library, but a reader who owns closures by their defining crate would count them first-party. The labels are left as the lanes wrote them.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-owner-corrections-2/correct.py
python3 tools/run_tests.py --only tests/test_alloc_owner_corrections_2_115.py
```
