# RE-008 #3919: the scheduled-cancel expiry scan in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item); the map and its
  Rust model belong to `node115-schedule-cancel`
  ([RE-010-node115-schedule-cancel-source](../RE-010-node115-schedule-cancel-source/)).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after `a395ec7d88` (merged PR #12096, the
  reset packet [RE-008-node115-begin-block-schedule-cancel-reset](../RE-008-node115-begin-block-schedule-cancel-reset/)).
  No reference source.
- Claim status: the due test, the counter and deadline writes, the handoff
  calls and their arguments, the Once force sites and the map after the
  scan and reset are observations from running the target's instructions.
  The map layout and the `+0x4b18` = `user_to_scheduled_cancel` mapping come
  from the reset packet. What `0x54dd4f0` does with a handed-off user is
  not observed here (it is recorded, not run); that it cancels the user's
  orders is the RE-010 inference for its driver twin `0x2bf9910`.
- Scope included: in begin_block `0x54a9c70`, from its entry to the fan-out
  `0x54aeeef`, the inlined expiry scan `0x54ac7f8..0x54acb25` (map iterator
  `0x4e19550`, key Vec, per-key call at `0x54acaa1`, build-mode Once force at
  `0x54b54b8`), then the new-day reset `0x4de2e00` and the rest up to the
  fan-out. The same scan inlined in the other begin_block copy `0x54b66b0`
  (original layout, map at `+0x3fa8`), run as a segment from `0x54b8f70` to
  its new-day test.
- Scope excluded: the body of `0x54dd4f0` (FDE `0x54dd4f0..0x54dd9fa`, its
  `perp_dex.rs` Location is at `0x54dd916`, see
  [RE-001-node115-loc-edge-54dd916](../RE-001-node115-loc-edge-54dd916/));
  the driver copy of the scan in `0x2bdf8f0`; begin_block copy `0x54b66b0`
  beyond its scan segment; trees of height 2 or more;
  leap-second nanosecond values; everything else in begin_block.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-schedule-cancel-expiry
python3 -B $P/verify.py --check          # about 5 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/node115-schedule-cancel/Cargo.toml --test begin_block_expiry_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/node115-schedule-cancel/tests/data/begin_block_expiry_115.tsv`;
`verify.log` is the output of `--check`.

## Method

The reset packet's world (subclassed), with the time triple at exchange
`+0x60` set to (today, seconds, nanoseconds). Only one call is replaced: each
call to `0x54dd4f0` records `(rdi - exchange, 20 bytes at rsi, rdx, r8d, r9d)`
and returns. The build-mode LazyLock (`0x64f01c0`, Once state `0x64f01d8`,
initial `.data` value 3) is forced for real through `Once::call`
(`0x5c87d50`, slot `0x64df9f0` by `R_X86_64_RELATIVE`); its initializer
`0x1568de0` completes in this world, as it does on the new-day path in the
earlier packets. The script records which force site ran.

Rows around each `now`: no deadline; yesterday; same date with one second
less and the largest nanoseconds; one nanosecond less; equal; one nanosecond
more; one second more and zero nanoseconds; tomorrow; 400 days back with
count `u64::MAX`; a negative-year date (`today - 760000` days) with count
`u64::MAX - 1`; midnight today; the last nanosecond of today; the last
nanosecond of yesterday. Three `now` values (2024-01-01 3600.5 s, 2024-02-29
1 s + 1 ns, 2024-12-31 86398 s + 999999998 ns), each in the small form
(head 0), a wrapped small form (head 9, capacity 13) and a height-1 tree,
on a new day and the same day. Plus empty maps, all-future, a 40-row mixed
tree, 60 due rows in a tree, 40 due rows in a wrapped small form with
saturated counts, and trees where the reset keeps 31 or 32 rows.

## Observations

1. The scan reads `now` from `+0x60/+0x64/+0x68` and ran in every case,
   before the new-day test at `0x54acb2a` (no branch skips it on the path
   from the entry here).
2. A row is due when its date is nonzero and either its date is below today
   as a signed dword (`jle 0x54ac950`; the negative-year row is due) or the
   date is today and (seconds, nanoseconds) <= now, compared unsigned
   (`seta` pair at `0x54ac98b..0x54ac99d`). Equal is due; one nanosecond or
   one second later is not; a later second with smaller nanoseconds is not.
3. For each due row: count + 1 saturating at `u64::MAX` (`cmove 0x54aca1c`;
   `u64::MAX - 1` and `u64::MAX` both give `u64::MAX`), date dword cleared
   (`0x54aca24`); seconds and nanoseconds stay. The form, capacity and head
   of the map do not change on the same day.
4. Every due key is handed off after the scan, in the map's iteration order
   (small form: deque order from head; tree: key order), one call each:
   `0x54dd4f0(exchange, &key, 2, _, 0xf, 0)`. `rcx` is not set by the caller.
   Statically, the key Vec (20-byte elements) is then deallocated through
   slot `0x64df4a0` (`0x54acac1`); the runs do not check that free.
5. When at least one key was due and the Once is not complete, the build-mode
   LazyLock is forced at `0x54b54b8` and its value discarded; the new-day
   path then finds it complete. Without a due key, a new day forces it at
   `0x54b5558` (after the cutoff call); the same day forces nothing.
6. On a new day the reset then removes every row the scan cleared, since
   their date is now 0 (tree of 60 due rows -> empty small form; tree of 40
   with 9 due -> 31 kept -> small form; with 8 due -> 32 kept -> tree).
7. The other compiled copy, begin_block `0x54b66b0`, inlines the same scan
   at `0x54b8f70..0x54b92a6` on the original layout (map `+0x3fa8`; per-key
   call `0x54dcfe0(state, &key, 2, _, 0xf, 0)` at `0x54b921f`; Once force at
   `0x54b96b4`, which rejoins at a second new-day test `0x54b96ba`). Run as a
   segment from `0x54b8f70` with `[rsp+0x18]` = a zeroed state block holding
   only the time triple and the map, it hands off the same keys in the same
   order, forces the Once in the same cases, and leaves the same map as
   `0x54a9c70` on all 34 inputs. The segment start is a choice of this
   script, not a function boundary.

## Results

34 cases, 400 handoff calls, 31 Once forces, 17 resets, 17 same-day maps
also checked against the Python statement in `expect_same_day`, and 34
segment runs of the `0x54b66b0` copy equal to the `0x54a9c70` result. Vectors
sha256 `2df88cfd...dc144e0a4` (full value in `verify.log`).

Rust: `node115_schedule_cancel::collect_due` (unchanged) gives the same set
of handed-off keys for all 34 lines, and `collect_due` then `reset_counts`
when `last < today` gives the same rows after
(`src/node115-schedule-cancel/tests/begin_block_expiry_115.rs`). The model
does not keep call order or the map form; `verify.py` checks those. The
test also derives the Once force site from the result and compares it. It
edits one line three ways (a handoff dropped, a due count not incremented,
a due deadline kept) and requires each to fail.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `jle 0x54ac950` inverted | `jan-small-same` | differs |
| `je 0x54ac982` removed (date-0 skip) | `jan-small-same` | differs |
| `seta` -> `setae` at `0x54ac990` | `jan-small-same` | differs |
| `cmove 0x54aca1c` removed | `jan-tree-same` | differs |
| selector `2` -> `1` at `0x54aca8b` | `tmix40` | stops (argument check) |
| selector `2` unchanged | `tmix40` | same |
| `0x54b66b0` segment: `jle 0x54b90d0` inverted | `jan-small-same` | differs |
| `0x54b66b0` segment: `cmove 0x54b919c` removed | `jan-tree-same` | differs |
| `0x54b66b0` segment unchanged | `jan-small-same` | same |

No byte window, identity or gate change is claimed.

## Next question

Run `0x54dd4f0` for one handed-off user with the selector-2 path (per-dex
visit of `+0x1338`, then the base calls) on a book with resting orders, and
record which orders it removes and what it emits.
