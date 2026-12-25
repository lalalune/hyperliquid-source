# RE-007-i3920: pair setter 0x2bf2a60 / 0x54cf1b0 and its Vec collect 0x234d370 / 0x5b97860 (issue 3920)

Partial packet: 4 windows, 3,000 bytes, 2,763 raw-equal (offline.log).

| start | bytes | component | raw-equal | status |
|---|---|---|---|---|
| 0x234d370 | 975 | foundation (dependency rust-alloc) | 945 | relocation-qualified match |
| 0x5b97860 | 975 | foundation (dependency rust-alloc) | 948 | relocation-qualified match |
| 0x2bf2a60 | 525 | dex-registry | 434 | same length, differs: two stack stores in another order |
| 0x54cf1b0 | 525 | dex-registry | 436 | same length, differs: same two stores |

## Observations (#115 bytes)
- 0x2bf2a60 takes (state, kind u8, f64, f64) and jumps through a 4-entry table. Kinds 0, 2 and 3 allocate a
  one-element Vec holding a pointer to state+0xbf0, +0x3dd0 or +0x3e88. Kind 1 calls 0x234d370 with a
  Chain of once(state+0x4088) and the L1Map at state+0x4058 (Small VecDeque or Large BTreeMap, 0x130-byte
  entries) whose rows yield row+0x38. Every collected pointer gets the two f64 arguments stored swapped,
  the Vec is freed, and 0x2beecd0 is called with (state, kind).
- 0x54cf1b0 is the same code with the same state offsets; it calls collect 0x5b97860 and 0x54cae80.
- 0x234d370 / 0x5b97860 are SpecFromIterNested::from_iter: initial capacity max(4, size_hint+1) and a call
  to L1Map IterMut::next 0x262ec80 (already registered by RE-001-i3906-foundation-l1map-iter-wave1).

## Inferences (from what the rebuild needed)
- The L1Map IterMut implements size_hint (Small: two slice lengths, Large: btree length); without it the
  collect is much smaller.
- The row type is laid out with the pair at +0x38 (repr(C) in the harness); rustc reordering moves it to 0.
- The map is mapped with one closure over iter_mut(), not values_mut().map().
- The setter sits in a library crate (as a bin item the btree front tag lands in another register), its
  recompute callee is crate-private (pub gives a GOT call), and IterMut::next has no inline(never)
  attribute (with it rustc exports the instance and calls it through the GOT; the node calls it directly).

## Unknowns
- The remaining set_pair difference: the node stores the Chain a-part (tag 1, pointer to state+0x4088)
  after the b-part; the rebuild stores it first. Tried without effect: Option::into_iter in place of
  once, Vec::from_iter, a let-bound first pointer. Worse: a helper method returning impl Iterator, binding
  the map iterator first. Names of the state fields and the kind enum are not known.
- What the four pairs mean. The owner table puts the setter under dex-registry by its callers.

## Reproduce
See offline.log: clean build of harness/ with rustc 1.95.0, build.py --write, --register,
--verify --rebuild, and asmdiff.py for the instruction diff.
