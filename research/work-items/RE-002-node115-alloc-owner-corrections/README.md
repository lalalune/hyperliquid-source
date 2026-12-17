# RE-002: library owner for 64 windows credited as first-party

- Component: rust-alloc dependency code. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: correction of an owner field. No comparison, byte, extent or gate changes.

The list has 65 windows. The bridge work tagged one of them, 0x35beca0 (376 bytes), before this packet landed, so
this packet moves 64 windows (45,563 bytes).

65 registered windows (45,939 bytes) were counted as first-party although the function they match is defined in the
Rust alloc library (63) or in core (2). They now all carry the dependency field. The component field keeps the
research allocation. These windows leave the first-party totals and enter the dependency totals.

## Evidence

[owners.json](owners.json) gives one proof per window: a file of the packet that matched it, and a quoted string from that
file. The proof is one of:

- the mangled symbol of the compiled body that was compared (35 windows, 2 of them core functions),
- the symbol fragment the packet's verifier selects the compiled body by,
- the function name or statement the packet itself gives. For ten bridge windows this is the sentence that all 15
  functions of its batch 21 are standard library code or drop glue. The exact function names of those ten are inferred.
- for two twins, the canonical window whose symbol is recorded.

| Allocated to | Function | Owner | Windows | Bytes |
| --- | --- | --- | ---: | ---: |
| bridge | BTreeMap::from_iter | rust-alloc | 2 | 944 |
| bridge | Vec::from_iter over btree_map::IntoIter | rust-alloc | 2 | 1,306 |
| bridge | Vec<(EthKey, FinishedDeposit)>::from_iter(btree_map::IntoIter) | rust-alloc | 1 | 769 |
| bridge | btree insert_recursing | rust-alloc | 3 | 15,715 |
| bridge | btree lower_bound | rust-alloc | 2 | 1,182 |
| bridge | btree remove_leaf_kv | rust-alloc | 4 | 12,517 |
| bridge | btree search_tree | rust-alloc | 2 | 752 |
| bridge | btree_map::IntoIter DropGuard::drop | rust-alloc | 2 | 643 |
| bridge | btree_map::IntoIter::drop | rust-alloc | 4 | 1,135 |
| bridge | btree_map::OccupiedEntry::remove_kv | rust-alloc | 2 | 700 |
| consensus | Arc::drop_slow | rust-alloc | 18 | 3,663 |
| consensus | Vec::drop | rust-alloc | 6 | 1,217 |
| consensus | vec::IntoIter::drop | rust-alloc | 1 | 121 |
| consensus | insertion_sort_shift_left | rust-core | 2 | 455 |
| exchange | Vec::clone | rust-alloc | 2 | 347 |
| exchange | Vec::from_iter over btree_map::IntoIter | rust-alloc | 1 | 673 |
| exchange | VecDeque::drop | rust-alloc | 1 | 160 |
| exchange | btree_map::IntoIter::drop | rust-alloc | 1 | 215 |
| l1-shared | VecDeque::clone | rust-alloc | 1 | 577 |
| orderbook | BTreeMap::from_iter over VecDeque | rust-alloc | 2 | 870 |
| orderbook | Vec::from_iter over vec_deque::IntoIter | rust-alloc | 2 | 1,352 |
| staking | btree search_tree | rust-alloc | 1 | 83 |
| storage | BTreeSet::fmt | rust-alloc | 3 | 543 |

The generic parameter is often a first-party type. That does not make the function first-party: its source is in
library/alloc. Drop glue (drop_in_place) of a first-party type has no library source and was not changed.

## Held

21 windows look similar but contain, or may contain, an inlined first-party closure or iterator. Their owner is
unchanged and open.

| Start | Allocated to | Why |
| --- | --- | --- |
| 0x2318720 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x2706500 | abci | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x3877fa0 | bridge | predicate is inlined |
| 0x3878410 | bridge | predicate is inlined |
| 0x3da3970 | bridge | Vec or slice release not told apart |
| 0x3da77d0 | bridge | Vec or slice release not told apart |
| 0x451db50 | l1-shared | iterator over first-party vote keys is inlined |
| 0x451f3b0 | bridge | iterator over a first-party SmallMap is inlined |
| 0x4550fd0 | bridge | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x4557cc0 | bridge | key comparison closure is inlined |
| 0x5345700 | bridge | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x53492e0 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5863ab0 | action-dispatch | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x59615d0 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5acc370 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b2d1d0 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b2e330 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b2e870 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b7bc60 | consensus | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b9ccf0 | bridge | library adapter or predicate around an inlined closure; the closure owner is not settled |
| 0x5b9dab0 | bridge | library adapter or predicate around an inlined closure; the closure owner is not settled |

12,573 first-party windows have no mangled symbol in their evidence, so this is not a complete review of first-party credit.

## Reproduce

    python3 research/work-items/RE-002-node115-alloc-owner-corrections/correct.py
    python3 -m unittest tests.test_alloc_owner_corrections_115

The script fails if a window is missing, has another extent or owner, or if a quote is no longer in its file.
Output is in [offline.log](offline.log).
