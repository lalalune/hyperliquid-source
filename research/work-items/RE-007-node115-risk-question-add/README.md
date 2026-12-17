# RE-007: node #115 add outcome to question 0x3c093d0 and question clone 0x3d37ae0 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Windows: complete `.eh_frame` FDEs `0x3c093d0..0x3c0958e` (446 B, no LSDA)
  and `0x3d37ae0..0x3d37ce0` (512 B, the question clone; it has an LSDA at
  `0x3047a0` that is NOT compared, only the `.text` extent is), both newly
  registered (no registry window overlapped them before this packet).
- Crate: `src/node115-risk-question-add` (MIT, `#![forbid(unsafe_code)]`),
  tikv-jemallocator 0.6.0 global allocator, `lto = "thin"`, 16 codegen units,
  overflow checks, all dependencies from vendored trees in the repository; the
  compared object is the post-ThinLTO `.rcgu.o` from `-C save-temps`.
- Claim status: 2/2 relocation-qualified (958 B, 863 raw-equal, 25 relocation
  fields, 0 non-relocation differences); CFI rows of `0x3c093d0` equal the
  target FDE (`cfi.sh | cfi_compare.py`); the clone's CFI is not compared. Names and types are inferences. No gate changes.
- Callees resolved by the relocations and already registered by other lanes
  (not credited here): `0x47172c0` (IndexMap hash), `0x3ed2b10` (get_index_of),
  `0x370ec10` (BTreeMap VacantEntry::insert_entry), `0x3ecf4e0` (insert_full).
  The clone's callees `0x39247e0`/`0x3924af0` (clone_subtree) and `0x392e0b0`
  (drop glue in its landing pad) are not compared here.

## Observations (binary)

`0x3c093d0(out, book, question, outcome)`, result 0x68 bytes at `out`:

1. Looks `question` up in the 0x78-bucket map at `book+0xd8` (one-entry fast
   path, else hash + get_index_of `0x3ed2b10`); the bounds check uses Location
   `0x6493b48` = indexmap `map.rs:820:30` (`get_mut`). Missing gives
   `0x8000000000000000` at `out+0` (String-capacity niche) and byte `0x18` at `out+8`.
2. Searches `outcome` in the question's BTreeSet at `+0x38` inline (keys at
   node `+0x8`, len u16 at `+0x62`, edges at `+0x68`); when absent calls
   `0x370ec10` with a VacantEntry (map, key, leaf handle).
3. Calls IndexMap hash and `0x3ecf4e0` (insert_full) on the u64 map at
   `book+0x48` with key `outcome` and value `question`; the result is unused.
4. Returns `0x3d37ae0(out, question_value)` (the clone). The clone copies the
   Strings at `+0x0` and `+0x18` (jemalloc malloc + memcpy), the word at
   `+0x30`, then the BTree collections at `+0x38` and `+0x50` through two
   different clone_subtree instances (`0x39247e0`, `0x3924af0`); an empty
   collection (length 0) skips the call.
5. Reached only through the pointer at `0x64e7ac0` (R_X86_64_RELATIVE), called
   from 3 sites (`callers.py`, output in `offline.log`).

## Inferences

- Source shape: `let q = book.questions.get_mut(&question).ok_or(E24)?;
  q.outcomes.insert(outcome); book.ids2.insert(outcome, question); Ok(q.clone())`.
  The question type is the one of `../RE-007-node115-risk-question-settle`
  (layout from the clone body; the zero-sized `Cell<()>` marker is kept so both
  packets share one model). The error is the u8 code enum of
  `../RE-007-node115-risk-indexmap-get-or-err` (code 0x18 for this map).
- The field at `+0x50` is a second `BTreeSet` of some element type other than
  u64: with `BTreeMap<u64, u64>` the clone's stores for that field come after
  the String stores and the body does not qualify (negative c), with `BTreeSet<(u64, u64)>`,
  `BTreeSet<String>` or `BTreeSet<u32>` the clone matches. The element type is
  unknown; the rebuild uses `(u64, u64)`.
- The clone stays out of line in the target. The rebuild needs a second caller
  of `Question::clone` (`copy_question`) for that (negative a); with one
  caller LLVM inlines it.

## Negative results

`negatives.py` rebuilds source variants in temporary copies; none qualifies
(`offline.log`): (a) no second `Question::clone` caller, (b) the
`ids2` insert before the outcome-set insert (both compared at `0x3c093d0`),
(c) the `+0x50` field as `BTreeMap<u64, u64>` (compared at `0x3d37ae0`).

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-question-add/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-question-add/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-add/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-question-add/callers.py 0x3c093d0
python3 research/work-items/RE-007-node115-risk-question-add/negatives.py
cargo +1.95.0 test --manifest-path src/node115-risk-question-add/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-question-add/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
