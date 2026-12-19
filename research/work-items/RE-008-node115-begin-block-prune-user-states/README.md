# RE-008 #3919: the step prune_book_empty_user_states in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main with open PR #12316 (oi-cap step copies). No
  reference source.
- Claim status: the guard, the book traversal order, which entries leave a
  book's `user_states`, the tree-to-ring change, which allocations are freed
  and the timer name are observations from running the target's instructions.
  That the two drivers are rayon `par_iter_mut` bridges is inferred from the
  split arithmetic, the registry thread count read at `+0x208` and the join
  entries they reach; the field names `r`, `b`, `u` come from
  [RE-006-user-states-prune-115](../RE-006-user-states-prune-115/).
- Scope included: in begin_block `0x54a9c70`, the step `0x54abc85..0x54ac215`
  (bucket guard at `+0x4cf8/+0x4d00`, the perp book-row driver `0x5b3d500`,
  the spot book driver `0x5b34420`, the per-book visits `0x5942dc0` (perp)
  and `0x5943f40` (spot) with their whole callee trees, including the
  filters `0x4de1240` / `0x4de3340` and, for the ring form, rayon's
  `in_worker` `0x5aac120` and join `0x59dce30` on a one-worker deque), run
  from the function entry with every other timed phase skipped, on the same
  day, up to the fan-out `0x54aeeef`.
- Also included: the same step inlined in begin_block copy `0x54b66b0`
  (`0x54b8627..0x54b8b72`) and in the driver `0x2bdf8f0`
  (`0x2be1831..0x2be1dbc`), each run as a segment on the original layout.
- Scope excluded: the split arms of the drivers of `0x54a9c70` (`0x59eeab0`,
  `0x59ef100`, `0x59eef80` halt the run); real thread pools (only the
  current worker exists; nothing is stolen); allocator failure; everything
  else in begin_block.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-prune-user-states
python3 -B $P/verify.py --check          # about 15 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_prune_user_states_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_prune_user_states_115.tsv`; `verify.log`
is the output of `--check`.

## Method

The world of [RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/)
(subclassed), with the stored day equal to today and the step's bucket set
per case. Perp book rows at owner `+0x4630` (`{cap, ptr, len}`, 0x200 bytes
each, books at row `+0x8`, count `+0x10`) and spot books at owner `+0x4648`
(`{cap, ptr, len}`), 0x120 bytes per book, in the layout of RE-006: slab
`+0x80/+0x88/+0x90` (0x110-byte slots, state word `+0`, user `+0xf8`),
`user_states` at `+0xe8` as a B-tree (`i64::MIN`, root, height, length;
nodes 0x4b0 / 0x510 bytes) or a ring (`cap, ptr, head, len`, 0x70-byte
entries, value at `+0x18`). A value (0x58 bytes) is `r` = Vec<u64> at `+0`,
`b` at `+0x20` (ring of 0xe0-byte rows; length `+0x38`), `u` at `+0x40`
(B-tree root, height, length `+0x50`); every nonempty `r` and ring `b`
buffer is a tracked allocation.

Stubs: allocator, memcpy/memcmp, clock, the step timer `0x51eaff0`, and
rayon's thread-local worker. `WorkerThread::current` `0x5bbd780` returns
the TLS slot `fs:-0x488`, which also `in_worker` `0x5aac120` reads at
`0x5aac15d`; it holds a fake WorkerThread: registry `+0x110` with a thread
count at `+0x208` of 0, job deque `+0x118` (inner: front `+0x100`, back
`+0x108`; buffer `+0x120`, capacity `+0x128` = 64, flavor byte `+0x130` = 1,
LIFO, read at `0x4e2ccb0`). The interpreter treats `lock` as a no-op (one
thread). Without the TLS worker the ring visit reaches rayon's global
registry and `getenv` (`0x5c8198d`) and stops.

After each run the script checks: the timer ran iff the bucket moved; the
visits were every perp book in row order, then every spot book, each once
(or none); in every book only bytes `+0xe8..+0x108` changed; every value
buffer of a removed user was freed and every kept one is live; every input
tree node and ring buffer was freed iff it is no longer reachable; all
reachable allocations are live.

37 cases: the guard fired, equal, above, never and at `u64::MAX`; each form
(tree, ring, wrapped ring) perp and spot; slab length shorter than the slab;
vacant (2), `0x500000002`, `0x102`, `0x200000000` state words; empty slab;
all, none and only-`r` users removed; empty maps of both forms; height-1
trees of 32 to 64 users with 0 to 40 removed, so that 31, 32 and 33 remain;
trees kept by 31 and 32 held slab users; rings of 40 and 49; three rows
(one empty) and two spot books; no books.

## Observations

1. Guard: exchange milliseconds (from `+0x60`, floored at 0) divided by
   `+0x4cf8`; the step runs only when the quotient is above `+0x4d00`,
   which it then stores (`0x54abd8f`). This is
   `BeginBlockPhase::PruneBookEmptyUserStates` (`+0x4188` on the original
   layout, `+0xb70` here).
2. When it runs, `0x5b3d500(len, 0, splits, 1, rows, len)` walks the perp
   book rows (`+0x4638/+0x4640`) and calls `0x5942dc0(scratch, book)` for
   each book of each row, then `0x5b34420(spot_ptr, spot_len)`
   (`+0x4650/+0x4658`) calls `0x5943f40(scratch, book)` for each spot book.
   Empty rows are skipped. Then the timer records `prune_book_empty_user_states`
   (`0x929e38`, 0x1c bytes).
3. Per book, both visits give the rule of RE-006 on both forms: an entry
   leaves when its `b` length (`+0x38`) and `u` length (`+0x50`) are both
   zero and no slab slot among the first `+0x90` whose low state dword is
   not 2 (`cmp dword [rax], 2` at `0x5942fa3` / `0x5944123`) holds that
   user. `r` plays no part; a removed value's `r` buffer is freed (the cases give
   removed users no `b` buffer).
4. Form after the step: a B-tree left with fewer than 32 entries is stored
   as a ring (32 stays a tree, 31 becomes a ring), also when nothing was
   removed and when the tree was empty; a ring stays a ring at any length
   (40 kept). The threshold is the tree-arm `cmp rax, 0x20; setb` at
   `0x4de14e8` / `0x4de35e8` (+0x2a8 of the two filters of
   [RE-006-user-remove-4ddf270](../RE-006-user-remove-4ddf270/)).
5. The ring form collects its candidates in parallel: `0x5429210` calls
   `in_worker` `0x5aac120`, whose job `0x59dce30` pushes the second half on
   the worker's deque (`0x59dcf14`), runs the first through `0x5b3b930`, pops
   its own job back (`0x4e2cc90`) and runs it. The tree form passes an
   empty first slice and takes `0x5b3db60` instead.

6. The other two hosts inline the same step on the original layout
   (fields from `0x7c0` up at `-0xb70`): bucket `+0x4188/+0x4190`, perp
   book rows `+0x3ac0`, spot books `+0x3ad8`. Copy `0x54b66b0` uses the
   row driver `0x5b35340` with the same visits `0x5942dc0` / `0x5943f40`;
   the driver `0x2bdf8f0` uses `0x29f89a0` / `0x29fb4b0` and the closures
   `0x2425d20` (perp) / `0x2425870` (spot) of
   [RE-006-user-states-prune-115](../RE-006-user-states-prune-115/), its
   timer through the registry-entry copy `0x26d4660`. Run as a segment from
   the label the oi-cap step's guard skips to (`rbx` = `[rsp+0x18]` = a
   state block chosen by the script, time words at `rbx+0x60`) to the label
   this step's guard skips to, each copy gives the same line as `0x54a9c70`
   on all 37 cases. In `0x2bdf8f0` the ring-form cases run the joins
   `0x2e41e50` / `0x2e41cf0` that RE-006 left unmodelled, so RE-006's rule
   also holds for the ring form of its closures (on these cases). The
   segment bounds are choices of the script, not function boundaries.

## Results

37 cases, 68 books, all reach the fan-out; forms after: both. 74 functions
of the target executed in `0x54a9c70`'s runs. 37 of 37 segment runs of each
other host give the same line. Vectors sha256 `30d0a0f8...e756832` (full value in
`verify.log`).

Rust: `exchange::begin_block::{prune_book_empty_user_states,
prune_book_user_states, PruneBook, PruneUser, UserStatesForm,
USER_STATES_TREE_MIN}` (new, `src/exchange/src/begin_block.rs`) reproduce
the bucket, whether the step ran, and the form and users of every book on
all 37 lines (`src/exchange/tests/begin_block_prune_user_states_115.rs`). A
second test feeds six wrong readings of the inputs (slab length ignored,
vacant slots hold, state compared as 64 bits, `b` ignored, `u` ignored, no
tree demotion) and requires each to disagree with some line.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `jbe 0x54abdcd` inverted (step entry) | `guard-fire` | differs |
| `jbe 0x54abdcd` inverted (step entry) | `guard-equal` | differs |
| `jbe 0x54abd88` inverted (bucket store) | `guard-fire` | differs |
| state 2 -> 3 at `0x5942fa3` (perp visit) | `slab-vacant` | differs |
| state 2 -> 3 at `0x5944123` (spot visit) | `spot-slab` | differs |
| tree minimum `0x20` -> `0x1f` at `0x4de14e8` | `tree32-drop1` | differs |
| tree minimum `0x20` -> `0x1f` at `0x4de35e8` | `tree32-drop1` | differs |
| registry with one thread | `rows` | stops at a driver's join |
| registry with one thread | `ring49` | same |
| unchanged | `rows` | same |
| `0x54b66b0`: `jbe 0x54b8744` inverted (step entry) | `guard-equal` | differs |
| `0x54b66b0`: unchanged | `rows` | same |
| `0x2bdf8f0`: `jbe 0x2be194e` inverted (step entry) | `guard-equal` | differs |
| `0x2bdf8f0`: unchanged | `rows` | same |

With one thread the ring collect of `ring49` splits and runs rayon's join
code for real (`0x59ee850`, `0x59eed20`, `0x5446b60`, `0x5447230`,
`0x59e2cb0`, `0x59e39c0`) and gives the same books; `rows` reaches the
book-row driver's own split arm, which the script halts.

Not covered: the 32-bit divide of the guard (`div ecx` at `0x54abe26`; the
world's time is above 2^32 ms), trees of height 2 or more, slab lengths
above the slab, nonempty `b` buffers of removed users.

No byte window, identity or gate change is claimed.

## Next question

Run the next timed step of `0x54a9c70` after `0x54ac215` up to the fan-out
`0x54aeeef`, or the fan-out itself with the same one-worker registry.
