# RE-007: node #115 question outcome settle 0x3c08e50 (relocation-qualified)

- Component ID: `exchange` (moved from risk, see Attribution correction) (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c08e50..0x3c090da` (650 B, no LSDA),
  newly registered (no registry window overlapped it before this packet).
- Crate: `src/node115-risk-question-settle` (MIT, `#![forbid(unsafe_code)]`),
  tikv-jemallocator 0.6.0 global allocator, `lto = "thin"`, 16 codegen units,
  overflow checks, unmodified indexmap 2.10.0 vendor copies of
  `src/node115-risk-spot-hold-release/vendor`; the compared object is the
  post-ThinLTO `.rcgu.o` from `-C save-temps`.
- Claim status: relocation-qualified (650 B, 607 raw-equal, 12 relocation
  fields, 0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.
- The callee `0x3d6e060` (`Vec<u64>::from_iter`, 526 B) is already registered
  (`node115-rsc-3d6e060`); the rebuild's own instance has the same normalized
  instructions, but it is not compared or credited here.

## Observations (binary)

`0x3c08e50(out, book, outcome, px: f64)`, result tag u16 at `out+0`:

1. Looks `outcome` up in the `IndexMap<u64, u64>` at `book+0x48` (one-entry
   fast path, else hash `0x47172c0` + get_index_of `0x3ed2180`, bounds check
   with Location `0x6493b30`); missing gives tag `0x1a2` with word 0 at `+8`.
2. Looks the value (a question id) up in the 0x78-bucket map at `book+0xd8`
   (get_index_of `0x3ed2b10`); missing gives `0x193` with byte 8 at `+2`.
3. Question word `+0x30` equal to `outcome` gives tag `0x191` with
   "cannot settle fallback outcome" (`0x7bb319`, 30 B).
4. `px == 0.0` gives `0x1a2`/0; `px != 1.0` gives `0x191` with
   "question outcomes must be settled to exactly 0 or 1" (`0x7bb2aa`, 51 B).
5. Otherwise builds `Chain<Once<u64>, Copied<btree_set::Iter<u64>>>` from
   word `+0x30` and the BTreeSet at question `+0x38` (root, height, length),
   collects it through `0x3d6e060`, and returns `0x1a2` with `Some` (1 at `+8`)
   and word `+0x30` re-read after the call when the Vec length is 2, else
   `0x191` with "cannot settle to 1 until all other outcomes are settled to 0"
   (`0x7bb2dd`, 60 B); the Vec is freed with `_rjem_sdallocx` (GOT `0x64df4a0`).
6. Reached only through the pointer at `0x64e7de8` (R_X86_64_RELATIVE), called
   from 3 sites (`callers.py`, output in `offline.log`).

## Inferences

- The question value is 0x68 bytes. Its derived clone `0x3d37ae0` (512 B, LSDA,
  not registered here) shows the fields: a String at `+0x0`, a second String
  at `+0x18`, the fallback outcome id at `+0x30`, the outcome-id BTreeSet at
  `+0x38` (its length is the count that `0x3c0a5b0` limits to 99) and a second
  BTree collection at `+0x50` (another clone_subtree instance; this rebuild
  uses `BTreeMap<u64, u64>`, while `../RE-007-node115-risk-question-add` shows
  that a `BTreeSet` of a non-u64 element reproduces the clone; `settle` does
  not touch the field). Field names are guesses.
- The re-read of `+0x30` after the collect (step 5) only appears when the
  compiler sees the question type as not `Freeze`: for a `Freeze` type the
  first load is reused (we attribute this to rustc's MIR GVN, which treats
  loads through `&T` with `T: Freeze` as stable) and the register allocation
  differs (negative a). None of the cloned fields can
  provide that, so the rebuild adds a zero-sized `Cell<()>` marker, which keeps
  the 0x68-byte layout. Why the real code reloads is UNKNOWN; the marker is a
  stand-in, not a claim about the original type. A `&mut` access through
  `get_mut` would also stop the reuse, but the target's bounds-check Location
  is indexmap `map.rs:762:26` (`0x6493b30`, `get`), not `map.rs:820:30`
  (`0x6493b48`, `get_mut`, used by `0x3c093d0`), so the lookups are `get`.
- The branchless BTreeSet iterator construction (root and height loaded
  unconditionally) appears when the iterator is built in a separate,
  LLVM-inlined helper that takes `&BTreeSet` (negatives b and c). This may also
  be the missing piece of the partial `../RE-007-node115-risk-spot-value-fold`.

## Negative results

`negatives.py` rebuilds three source variants in temporary copies; none
qualifies (`offline.log`): (a) `Question` without the `Cell<()>` marker, (b) the
iterator chain written inline in `settle`, (c) `ids_of` marked `#[inline]`.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-question-settle/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-question-settle/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-settle/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-question-settle/callers.py 0x3c08e50
python3 research/work-items/RE-007-node115-risk-question-settle/negatives.py
cargo +1.95.0 test --manifest-path src/node115-risk-question-settle/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-question-settle/register.py
```
All dependencies resolve offline from vendored copies already in the
repository (jemalloc from `src/node115-risk-spot-keyed-refresh/vendor`). `callers.py` needs
`work/index/node-115-fde.tsv` from `make fde-index`. Nothing here runs the captured node.

## Attribution correction (2026-12-17)

This window was first registered under risk because of its placement next to the question/outcome book functions and
the shared book maps. callers.py (offline.log) shows that 0x3c08e50 has no direct callers. One RELATIVE pointer (GOT
slot 0x64e7de8) is used by 3 indirect calls in 0x2c5bac0, 0x55d4150 and 0x55d4420. The last two are registered
exchange windows (node115-fp-exchange-settle-outcome-*), and all three reference the literal "invalid settlement
price, details must be ...". Outcome settlement is exchange scope, so the window and crate now belong to the exchange
component. Bytes, relocations and the window id are unchanged. The crate and packet directory keep their names.
