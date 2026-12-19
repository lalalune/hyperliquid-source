# RE-008 #3919: the user visits and B-tree windows of node #115's begin_block new-day step

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `7563ac2b00` (with this lane's
  [RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/)).
  No reference source.
- Claim status: the visit order, the per-user layouts, the kept entries, the
  form of each rebuilt window and which tree nodes are freed are observations
  from running the target's own instructions. "Window", "user", and the std
  `BTreeMap::split_off` + small-form conversion source shape are inferences
  that agree with all 42 vectors.
- Scope included: begin_block `0x54a9c70` from its entry to the first rayon
  fan-out call `0x54aeeef`, as in the new-day packet, now with the two user
  visits run: the dex bridge `0x3ec18c0` (sequential loop `0x3ec18f9`) and the
  spot callback `0x3ddbb40` (sequential loop `0x3ddbc33`), the per-user step
  `0x3674a40`, its rebuild `0x3cebeb0`, and the B-tree form of every window in
  `0x3ceb880` and `0x3cebeb0`, including the tree drain `0x390e190`.
- Scope excluded: rayon's split path (`0x3b91cb0`, `0x3b91230`: the run halts
  there), trees of height 2 or more, more than one perp dex, the row rotation
  (covered by the new-day packet), the writer of `+0x6c`, every timed phase
  and everything after `0x54aeeef`.

## Reproduce

Python 3.12, standard library only. The binary is read as data and never
executed; the run uses `tools/x86_115.py` through the new-day packet's world.

```sh
P=research/work-items/RE-008-node115-begin-block-user-windows
python3 -B $P/verify.py --check          # about 10 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_user_windows_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates `src/exchange/tests/data/begin_block_user_windows_115.tsv`.
`verify.log` is the output of `--check`.

## Method

The world, date setup and stop points are the new-day packet's `Day` world
(subclassed, not copied). Changes:

* The bridge and callback hooks are removed, so `0x3ec18c0` and `0x3ddbb40`
  run. `0x5bbd780` (rayon `WorkerThread::current`) returns a registry whose
  thread count (`+0x208`) is 0. Both callers compute
  `splits = max(threads, len == usize::MAX)` (`0x44733db..0x44733ee`,
  `0x3ddbb81..0x3ddbb94`), so with 0 the bridge and the callback take their
  own sequential loops for every length. The join entries `0x3b91cb0` and
  `0x3b91230` halt the run if reached; none was.
* Dex users: the world's IndexMap entries at clearinghouse `+0x68` (pointer)
  and `+0x70` (count), stride `0x98`; the window of user i is at entry
  `+0x28` (the loop at `0x3ec18fc` adds `0x28` and steps `0x98`).
* Spot users: pointer and count at spot `+0x378/+0x380` (exchange
  `+0x3f8/+0x400`), stride `0x70`, window at entry `+0x20` (`0x3ddbc3b` adds
  `0x20`, `0x3ddbc4b` steps `0x70`). These are read at `0x3bfa204`.
* B-tree windows: first word `0x8000000000000000`, then root, height and
  length. Leaf node `0xe8` bytes: values 11 x 16 at `+0`, parent `+0xb0`,
  keys 11 x i32 at `+0xb8`, parent index `+0xe4`, length `+0xe6`; internal
  node `0x148` bytes with 12 edges at `+0xe8`. Height-1 trees have leaves of
  5 to 11 entries. Each node is registered with its size, so the target's
  frees are checked by `sdallocx` size.
* After each run every input tree node must be freed exactly when it is not
  part of a kept tree, and every kept node must still be live.

## Observations

1. Each rebuild of the new-day step is followed by the visit of that owner's
   users, in user order: `dex0`, `du0..`, then `spot`, `su0..`. Every visit
   calls `0x3674a40(user window, cutoff)` with the same packed cutoff as the
   owner (`esi` reloaded from the shared cell at `0x3ec1900` and `0x3ddbc40`).
   No visit happens without a new day.
2. A user window is rebuilt exactly like the owner window: the small form
   keeps the suffix from the binary-search partition point of `key < cutoff`
   in a buffer of capacity equal to the kept count, head 0 (for unsorted and
   wrapped input the same `VecDeque::partition_point` + `split_off` suffix as
   the new-day packet). An empty kept part has capacity 0.
3. A B-tree window (owner or user) keeps every key `>= cutoff`. If at most 31
   entries are kept the result is the small form with capacity equal to the
   kept count and head 0; with 32 or more it stays a B-tree. The test is
   `cmp r13, 0x1f; ja` at `0x3cec1d2` (users) and `0x3cebba2` (owners). A
   small window is never converted into a tree here (`big`: 46 kept stays
   small).
4. All dropped tree nodes are freed with their sizes and the kept tree's nodes
   stay live. A second threshold `cmp rax, 0x1f` at `0x3cec00e` applies to
   the dropped part; it is not observable here because that part is freed.

## Results

`verify.py`: 42 cases, 79 user visits; each small shape of the new-day packet
as one dex and one spot user, with and without a new day; 0 to 5 dex and 0 to
4 spot users; fifteen tree shapes (0, 1, 6, 11, 31, 32, 36, 37, 38, 60, 71, 80 and 130
entries; kept 0, 1, 3, 11, 30, 31, 32, 33, 40 and 60); a mixed case; a leap-year cutoff.
Kept trees have height 1. Vectors sha256 `93c9dd35...05d1471` (full value in
`verify.log`).

Rust: `exchange::begin_block::begin_block_new_day_windows` with `DayMap`
(`Small`/`Tree`, `DayMap::trim`, `DAY_MAP_SMALL_MAX = 31`), `DayOwner` and
`DayVisit` in `src/exchange/src/begin_block.rs` gives the same cutoff, visit
order and all four groups of windows (form, capacity, entries) for all 42
lines (`src/exchange/tests/begin_block_user_windows_115.rs`). Its test also
edits two committed lines (a kept 32-entry tree claimed small, a dropped user
visit) and requires each to fail. `begin_block_new_day` now shares the date
test (`new_day_cutoff`); its 89 vectors still pass.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| registry with one thread | `users2-1` | stops: rayon join reached |
| registry with one thread | `user-wrap` (one user) | same |
| `0x1f` -> `0x1e` at `0x3cec1d2` | `tree-t31` | differs |
| `0x1f` -> `0x20` at `0x3cec1d2` | `tree-t32` | differs |
| `0x1f` -> `0x1e` at `0x3cebba2` | `tree-t31` | differs |
| `0x1f` -> `0x1e` at `0x3cec00e` | `tree-tres31` | same |
| `-21` days at `0x54acd57` | `users2-1` | differs |

No byte window, identity or gate change is claimed.

## Limits and next question

The parallel split itself (rayon join, more than one thread) is not run; the
users are independent, so order and splitting cannot change the result unless
a user window is shared. Trees of height 2 or more and the B-tree shape of a
kept tree are not compared. Next: the writer of `+0x6c` (begin_block never
writes it) and the timed phases after the fan-out, which need the locked
`cmpxchg`/`xadd` decodes noted in the new-day packet.
