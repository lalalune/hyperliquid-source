# RE-008 #3919: the scheduled-cancel reset in node #115's begin_block new-day step

- Component ID: exchange (issue #3919, `begin_block` item); the map and its
  Rust model belong to `node115-schedule-cancel`
  ([RE-010-node115-schedule-cancel-source](../RE-010-node115-schedule-cancel-source/)).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after `833a0cb922` (merged PR #12014). No
  reference source.
- Claim status: the call, its argument, the kept rows, the counters, the form
  after the reset and the freed nodes are observations from running the
  target's instructions. That `+0x4b18` is `user_to_scheduled_cancel`
  (`+0x3fa8` in the original layout) comes from
  [RE-008-abci-state-fields-115](../RE-008-abci-state-fields-115/) and
  [RE-009-state-encoder-layout-115](../RE-009-state-encoder-layout-115/) plus
  the `+0xb70` copy shift; it is consistent with the 48-byte rows seen here.
- Scope included: in begin_block `0x54a9c70` from its entry to the fan-out
  `0x54aeeef`, the new-day call `0x54acb43` to `0x4de2e00` and everything it
  runs (small-form retain `0x57f0120`, tree walk and deletion, tree-to-small
  conversion); direct calls of the two other compiled copies `0x2dceaf0`
  (driver `0x2bdf8f0`) and `0x4de0910` (begin_block copy `0x54b66b0`, call
  at `0x54b92b7`) on the same maps.
- Scope excluded: the expiry scan that hands due users to cancellation (see
  Observation 5), trees of height 2 or more, the shape of a kept tree, and
  everything else in begin_block.

## Correction to the new-day packet

[RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/)
describes the new-day step as `0x54acd33..0x54acdf4` and `0x54acba9..`. It
missed the first part: `0x54acb2a` tests `+0x6c < +0x60` (`jge 0x54acd33`
skips) and on a new day calls `0x4de2e00(exchange + 0x4b18)` at `0x54acb43`,
before the tracker check and the cutoff. That packet's runs executed it on an
empty map (it is in its 32 executed functions); its vectors are unaffected.
That packet's open question, the writer of `+0x6c`, is answered statically by
[RE-010-schedule-cancel-core-115](../RE-010-schedule-cancel-core-115/): the
clock update `0x2bdf270` stores the previous time triple to `+0x6c`
(`0x2bdf2ce`, qword) and `+0x74` (`0x2bdf2c8`) before installing the new one,
so `+0x6c` is the previous block's date. Not emulated here.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-schedule-cancel-reset
python3 -B $P/verify.py --check          # about 11 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/node115-schedule-cancel/Cargo.toml --test begin_block_reset_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates `src/node115-schedule-cancel/tests/data/begin_block_reset_115.tsv`;
`verify.log` is the output of `--check`.

## Method

The new-day packet's `Day` world (subclassed). The map header (32 bytes at
exchange `+0x4b18`, inside the world's skipped range) is declared readable.

* Small form `{cap, ptr, head, len}` of 48-byte rows: key 20 bytes at `+0`,
  count u64 `+0x18`, date i32 `+0x20`, seconds `+0x24`, nanoseconds `+0x28`
  (offsets from `0x57f016f`/`0x57f0177`).
* B-tree form: first word `i64::MIN`, root, height, length. Leaf `0x1f0`
  bytes: parent `+0`, 11 values of 24 bytes at `+8` (count, date, seconds,
  nanoseconds), 11 keys of 20 bytes at `+0x110`, parent index `+0x1ec`, length
  `+0x1ee`; internal node `0x250` bytes with edges at `+0x1f0` (from
  `0x4de2e60`, `0x4de3063..0x4de30b7`). Keys are sorted bytewise.
* Every deadline is in the future (dates today+1..+3), so the expiry scan
  selects nothing. Date 0 is "no deadline".
* After each run each input tree node must be freed exactly when it is not in
  the result tree.

## Observations

1. `0x4de2e00` runs exactly once per new day, with `rdi = exchange + 0x4b18`,
   and never on the same day.
2. Every kept row's count (u64, including `u64::MAX`) becomes 0; rows with
   date 0 are removed; date, seconds and nanoseconds of kept rows and the
   order are unchanged.
3. Small form: retained in place; capacity and head are kept (`dead5`: head 2,
   capacity 6, all removed). Tree form: at most 31 kept rows come back in the
   small form, capacity = rows, head 0 (`cmp rax, 0x20; setb` at `0x4de31c9`);
   32 or more stay a tree. A small map is never converted to a tree.
4. `0x2dceaf0` and `0x4de0910` give the same map (form, capacity, head, rows)
   as `0x4de2e00` on all 20 new-day inputs.
5. A row whose deadline is not in the future reaches the cancellation handoff
   even without a new day: a probe with one row dated yesterday stopped in
   std's environment lock (`0x5c8198d`, unmodelled indirect call) on the same
   day. This expiry scan precedes the reset and is not covered here.

## Results

40 cases: 9 small and 10 tree shapes (0 to 60 rows, wrapped, all dead, all
alive, every other, two of three, 31/32 kept) with and without a new day,
plus a 400-day gap and a stored day ahead of today. 20 resets, 40 twin runs.
Vectors sha256 `fc328c5d...4aa7385` (full value in `verify.log`).

Rust: `node115_schedule_cancel::reset_counts` (unchanged) gives the same rows
for all 40 lines when applied on `last < today`
(`src/node115-schedule-cancel/tests/begin_block_reset_115.rs`). It models a
logical map, so the form is checked by `verify.py` only. Its test also edits
two committed lines (a count left at 9, a removed row kept) and requires each
to fail.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `jge 0x54acb38` inverted | `odd8wrap` (new day) | differs |
| `jge 0x54acb38` inverted | `odd8wrap-same` | differs |
| `je` -> `jmp` at `0x57f017b` (small keep test) | `alive5` | differs |
| `je` inverted at `0x4de30b7` (tree keep test) | `todd40` | differs |
| `0x20` -> `0x21` at `0x4de31c9` | `tdrop32` | differs |
| `0x20` -> `0x1f` at `0x4de31c9` | `tdrop31` | differs |
| `0x20` unchanged | `tdrop31` | same |

No byte window, identity or gate change is claimed.

## Next question

Emulate the expiry scan before the reset (due rows, saturation, deadline
clear) up to the cancellation handoff in `0x54a9c70`, with the handoff
recorded rather than run.
