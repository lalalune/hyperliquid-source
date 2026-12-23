# RE-010 #3919: L1Map member filter Map::try_fold step (0x294d600)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, ELF virtual addresses.
Static comparison only. Base bad2a076e0.

## Result

[probe.rs](probe.rs) is a cargo cdylib (rustc 1.95.0, opt-level 3, overflow checks,
16 codegen units, thin LTO, `-Cllvm-args=-import-instr-limit=50`), built by
[verify.py](verify.py). Its one `Map::try_fold` body matches the complete #115 FDE
0x294d600 (291 bytes, 279 raw-equal, 0 differences outside the three PLT32 fields,
[offline.log](offline.log)). The window was unregistered on main at the base.
Component foundation, dependency rust-core: a core generic over l1 map types. Its caller,
`BTreeSet::from_iter` 0x22bce50, is registered as foundation by RE-001-node115-filtered-row-sets.
The window was on the exchange-p01 work list only by address.

Two of the three callees compiled in the same build equal their #115 bodies:
`VecDeque::binary_search_by` 0x57f54e0 and B-tree `search_tree` 0x4d37ea0. Both were
already registered and are not credited here. The B-tree `Iter::next` 0x238e850 is not
reproduced by this build.

## Source

```rust
v.owners.iter().map(|(k, _)| *k).filter(|&k| v.seen.contains_key(&k)).collect::<BTreeSet<Address>>()
```

`owners: L1Map<[u8; 20], [u64; 28]>` (248-byte VecDeque rows), `seen: L1Map<[u8; 20], u64>`.
`L1Map::iter` returns `Either<Map<vec_deque::Iter, |(k, v)| (k, v)>, btree_map::Iter>` with only `next`
implemented, so the default `try_fold` calls `next` in a loop. `contains_key` is
`binary_search_by(..).is_ok()` for the VecDeque and `BTreeMap::contains_key` for the tree.

## Observations

- The iterator tag 2 selects the VecDeque branch. That branch is the inlined
  `vec_deque::Iter::next`: it swaps in the second slice when the first is empty and advances by 0xf8.
  Any other tag calls 0x238e850.
- The predicate reads the L1Map niche (`cmp 0, [map]` with `jno`). A VecDeque calls 0x57f54e0 and tests
  Ok. A tree calls 0x4d37ea0 (B-tree node: u64 values at +8, 20-byte keys at +0x60, len at +0x13e)
  and tests Found.
- The 20-byte key is copied twice to the stack (rsp+0x30, rsp+0x10). The lookup uses the second
  copy. The returned `Some(key)` is read again from the row.

## Negative results (offline.log and verify.py)

- Without `-import-instr-limit=50` thin LTO imports and inlines `search_tree`: the body is 468 bytes.
- `--forms` builds the committed probe with the collect expression replaced, all with the import limit:
  `.map(|(k, _)| k).filter_map(|k| if seen.contains_key(k) ..)` 257 B,
  `.map(|(k, _)| *k).filter(|k| ..)` 278 B, `.map(|(&k, _)| k).filter(|k| ..)` 278 B,
  `.copied().filter(|k| ..)` 278 B, `.filter(|&&k| ..).copied()` 235 B. None is equal. Only the `|&k|`
  pattern (a second copy of the key) gives the 291-byte body.

## Inferences and unknowns

- The original names and value types are unknown. RE-001-node115-filtered-row-sets places this
  collection in consensus vote rounds (owners and seen maps of one ballot). That attribution is
  theirs and is not tested here.
- Relocation destinations in records.json are read from #115 and checked by kind (FDE start, PLT).
  They are not produced by linking.

## Reproduce

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-l1map-member-find/Cargo.toml
python3 research/work-items/RE-010-node115-l1map-member-find/verify.py --rebuild --self-test --import-control --forms
```
