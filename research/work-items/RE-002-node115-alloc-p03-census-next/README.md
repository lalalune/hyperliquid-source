# RE-002-node115-alloc-p03-census-next: DedupSortedIter::next 0x3654140

Status: **1 window / 842 B matches #115 outside its 5 relocation fields** (822 bytes compared directly); the exception
table is equal and every operand resolves consistently (offline.log). Callee bodies are not compared here.

## What the node shows (observation)

- 0x3654140 (842 B, one complete .eh_frame FDE) is `<DedupSortedIter<K, V, vec::IntoIter<(K, V)>> as Iterator>::next`,
  called once from bulk_push 0x356b7a0 (already registered by RE-002-node115-alloc-p03-unit-splits).
- Key equality compares bytes 8..28 of the 32-byte key first (16 + 4 bytes, pcmpeqb) and then the word at offset 0.
- Dropping the value of a duplicate inlines the whole L1Map-shaped field: the tree arm builds a `btree_map::IntoIter` and
  calls 0x393cba0 (drop_in_place of that IntoIter, 1,920 B, matched by the sysroot census in harness rsc5_nearfix_md crate
  hl_n5mma_lib, w2), the deque arm calls VecDeque Drop 0x458cd30 and frees cap times 96 bytes.

## Source and build (what was compiled)

`harness/` is a copy of RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_md. Only two things differ:
`harness/lma/src/lib.rs` gets `next_rows()` at the end (called from `run_all`), and `harness/Cargo.toml` builds
`hl_n5mma_lib` at codegen-units = 16 instead of 2. `next_rows()` takes `BTreeMap::<Key, Value>::from_iter::<Vec<_>>`:

- `Key { address: Address([u8; 20]), word: Word(u64) }`, derived Eq/Ord. A newtype word is laid out before the address,
  so memory order is (word, address) while comparison order is (address, word), as in the node.
- `Value = Three<Either, [u64; 3], Result<VecDeque<([i64; 4], Inner)>, BTreeMap<[i64; 4], Inner>>>`, `Inner` = the w2
  value of the census crate. These are layout stand-ins: the real field types and names are not recovered.

Inference: the node instantiates the same library code for a key and value with these layouts, in a crate context where
the IntoIter drop has dying_next inlined and the BTreeMap drop is inlined into next. The owner of the map is not
identified past its caller; the window is tagged component foundation (owner of the caller), dependency rust-alloc.

## Negative results (scratch builds, not committed)

- RE-002-node115-alloc-p03-unit-splits full-16 and next-layouts copies with key `Bytes<32>`: next 745 B (BTreeMap::drop
  and dying_next out of line), at units 2/3/4/8/16 also 1603/2203/4293 B (next inlined into bulk_push).
- A standalone 2-crate copy of this recipe with only `next_rows()` and the w-style fn-pointer context: 770 B at 16 units.
- Inside the census crate at 16 units: key `([u8; 20], u64)` 838 B (address laid out first), `(u64, [u8; 20])` 850 B
  (word compared first), `([u8; 20], NonZeroU64)` 838 B, a named struct with a plain u64 838 B,
  `(Bytes<20>, Reverse<u64>)` 850 B; key `Bytes<32>` 821 B (8 units). Units 2/3/4/6 with `([u8; 20], u64)`:
  824/766/838/838 B.

## Reproduce

    python3 -B research/work-items/RE-002-node115-alloc-p03-census-next/rebuild.py            (replay from bodies.bin)
    python3 -B research/work-items/RE-002-node115-alloc-p03-census-next/rebuild.py --build DIR --write --discover
    python3 -B research/work-items/RE-002-node115-alloc-p03-census-next/register.py           (shard check)
    python3 -B research/work-items/RE-002-node115-alloc-p03-census-next/refresh.py DIR        (offline.log, MANIFEST)

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `DedupSortedIter::next` | 1 | 1 | 842 | 822 |
| Total | | 1 | 1 | 842 | 822 |
<!-- /table -->
