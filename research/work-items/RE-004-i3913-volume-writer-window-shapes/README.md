# RE-004: How does the node #115 perp volume writer store a fill in a window that is not a small deque already holding the date?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `9ec5f3d02e751ac282029f6e9dff93637e96d013` at packet start.
- Claim status:
  - **observation**: the instruction bytes, FDE extents and every interpreted output listed below;
  - **inference**: the names deque, tree, user window and aggregate window;
  - **unresolved**: the items listed under Results.
- Scope included: the window paths of the perp volume writer `0x44896f0..0x448a362`, which the
  issue lists as not interpreted. These are a missing fill-date row (`0x4548860` insertion), deque
  growth, the 64-row deque to B-tree conversion, B-tree windows (present, absent, full leaf) and
  the B-tree to deque conversion under 32 rows. Both windows are covered: the user's window at map
  value `+0x28` (`0x3cd6230`, `0x3f18230`) and the DEX aggregate window at `+0x2f8` (`0x3cd2dd0`,
  `0x3f163b0`). The 14-day readers `0x3674670` and `0x5b015a0` are also run on the windows written.
- Scope excluded:
  - the HIP-3 scales (see `../RE-004-i3913-volume-writer-scale-table`) and settlement;
  - the user-set loop `0x4489f5a`;
  - trees of height 2 or more, and splits that propagate to the root;
  - overflow of a lane (reporter `0x4524e40`);
  - allocation failure.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, with Python 3.12 and the pinned artifact:

```sh
python3 research/work-items/RE-004-i3913-volume-writer-window-shapes/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test window_shapes_emulation
(cd research/work-items/RE-004-i3913-volume-writer-window-shapes && sha256sum -c MANIFEST.sha256)
```

`verify.py` uses the standard library and `tools/x86_115.py`, together with the `Writer` hooks of
`../RE-004-node115-volume-maker-lane-115/verify.py`. It reads the ELF bytes and never executes the
binary, and it finishes in a few seconds. `--write` regenerates `cases.tsv`, which the Rust test
reads. Without `--write` the file must equal the regenerated text. [offline.log](offline.log)
holds both outputs.

## Evidence

### How the cases run

The writer runs from entry to return with side 1, marker 1, fee-record kind 2, a plain DEX,
notional 123,456,789,000, DEX `+0x4e0` = 0.75 and fill date 20,000. With these inputs it adds
A = 9,259,259 to lane 1 of the user's date row and (A, B) = (9,259,259, 9,259,259) to the
aggregate's date row.

What runs as target code and what is hooked:

- **Hooked as in the lane packet, with argument checks:** the user map (`0x4717440`,
  `0x3ee6740`, `0x4717ed0`) and the day slot `0x64e0aa0` (integer subtraction).
- **Target code:** every other function the writer and the readers reach. That is 33 functions
  by FDE and 3,291 distinct instructions, including:
  - the window entries `0x3cd6230` and `0x3cd2dd0`;
  - the binary search `0x4551c20`;
  - the deque insertion `0x4548860` and its growth `0x455de90` (via `0x64eac98`);
  - the B-tree insertion `0x370e6a0`;
  - the tree-to-deque collectors `0x3db76c0`/`0x3dd4200` and the tree drain `0x390e190`;
  - the deque-to-tree builders `0x3880090`/`0x387df20`.
- **Indirect calls:** every `R_X86_64_RELATIVE` slot of `.got` holds its loaded value.
- **Hooks for the remaining slots:**
  - `0x64df480` (malloc-style: the size alone in `rdi`): bump allocator, fills each block with 0xA5;
  - `0x64df588` (realloc: pointer, size): copies the old bytes and poisons the old block;
  - `0x64df4a0` (release: pointer, size): checks that the block is known and poisons it;
  - memcpy/memmove/memset (GLOB_DAT `0x64df508`, `0x64df568`, `0x64df750`): copy or fill;
  - panic, allocation-failure and unexpected allocator slots: stop the case.

Window layout. These are observations, laid out from the bytes below and confirmed by the
results:

- **Deque:** four words (capacity, pointer, head, length) with 24-byte rows: date i32, lane 0 at
  `+0x08`, lane 1 at `+0x10`.
- **B-tree:** first word `i64::MIN`, then the root, the height and the length.
- **Tree nodes:**
  - leaves of 0xe8 bytes: values of 16 bytes at `+0x00`, parent at `+0xb0`, i32 keys at `+0xb8`,
    parent index at `+0xe4`, length at `+0xe6`;
  - internal nodes add edges at `+0xe8`.

After each run `verify.py` walks the tree. It checks lengths, parent links and the minimum of 5
rows in a non-root node.

### Interpreted observations (16 cases, 32 windows; [cases.tsv](cases.tsv))

| Case (window changed) | Before | After |
| --- | --- | --- |
| user deque append / middle | deque of 3 / 4 rows without the date, capacity 8, head 6 | deque of 4 / 5 rows, head 6 / 5 |
| user deque full | deque of 4 rows, capacity 4, head 2 | deque of 5 rows, capacity 8, head 6 (one realloc) |
| user deque 63 absent | deque of 63 rows | deque of 64 rows |
| user deque 64 present | deque of 64 rows with the date | deque of 64 rows |
| user deque 64 absent / aggregate deque 64 absent | deque of 64 rows without the date | B-tree of 65 rows, height 1, 7 nodes |
| user tree 40 present / absent, aggregate tree 40 absent | B-tree of 40 rows (5 nodes) | B-tree of 40 / 41 rows, 5 nodes |
| user tree 40 absent full leaf | B-tree of 40 rows, target leaf holds 11 keys | B-tree of 41 rows, 6 nodes (leaf split) |
| user tree 32 present | B-tree of 32 rows | B-tree of 32 rows |
| user tree 31 present / aggregate tree 31 present | B-tree of 31 rows | deque of 31 rows, capacity 31 |
| user tree 31 absent | B-tree of 31 rows | deque of 32 rows, capacity 62 |
| aggregate deque empty | deque of capacity 0 | deque of 1 row, capacity 4, head 3 |

The following holds in every case:

- **Rows:** the logical rows after the run equal the rows before it, with the date row created
  with zero lanes when it was absent and the deltas added to it. Every other row and the other
  window are unchanged.
- **Window kind:** a tree with fewer than 32 rows becomes a deque, even when the date is present.
  A deque that lacks the date and holds 64 or more rows becomes a tree before the insertion.
  Nothing else changes the kind.
- **Readers:** `0x3674670` returns (sum of lane 0, sum of lane 1) of the user rows dated
  19,987..20,000. `0x5b015a0` returns the sum of lane 0 of those aggregate rows. This holds on
  deques and trees alike.
- **Counters:** the counters at `+0x50/+0x58/+0x60` gain (A, B, 0).

### Byte observations

`verify.py` checks 22 byte facts and 15 FDE extents, among them:

- `0x3cd6257` `neg` / `seto` and `0x3cd625d` `cmp $0x20` / `setb`: a tree is recognized by
  `i64::MIN`, and it is collected (`0x3db76c0`) when it holds fewer than 32 rows. The aggregate
  path has the same bytes at `0x3cd2dfd`, with collector `0x3dd4200`.
- `0x3cd639b` `cmpq $0x3f,0x18(%r14)` and `jbe`: after a failed search (`0x4551c20`), 64 or more
  rows convert the deque (`0x3880090`). The aggregate path uses `0x3cd2f3b` and `0x387df20`.
- `0x3cd64e3` and `0x3cd6505`: node length at `+0xe6` and keys at `+0xb8`. Edges are at `+0xe8`
  (`0x3cd6539`).
- `0x3f182ab` / `0x3f182ae`: a new deque row is zeroed before `0x4548860`. A new tree row gets
  zero lanes through `0x370e6a0`. Tree values are 16 bytes (`0x3f18299`).

Six one-byte mutations are each detected:

- user tree threshold 32 → 31 (`0x3cd6260`) and user deque threshold 0x3f → 0x40 (`0x3cd639f`);
- the same two for the aggregate (`0x3cd2e00`, `0x3cd2f3f`);
- the demotion test inverted (`0x3cd626a`);
- the new deque row not zeroed (`0x3f182ad`).

## Implementation and comparison

`src/node115-fees/src/daily_lanes.rs` held only the read side of these windows. It says that
promotion is out of its scope, and `RE-004-i3913-a-daily-lanes` pins it, so it is unchanged. The new
module `src/node115-fees/src/daily_credit.rs` adds the following:

- `day_entry`: the lane pair of a date. A tree of fewer than 32 rows becomes a deque. An absent
  date in a deque of 64 or more rows turns the deque into a tree. Otherwise the date row is
  inserted with zero lanes at its sorted position.
- `day_entry_with_limits`: the same function with both limits as parameters.
- `TREE_TO_RING_BELOW = 32` and `RING_TO_TREE_AT = 64`.

`tests/window_shapes_emulation.rs` reads `cases.tsv` and checks the following:

- For all 32 windows, `day_entry` plus the deltas gives the interpreted kind and rows.
- `DailyVolumes::previous_days` on the result gives the interpreted reader values.
- All four kind transitions occur.
- Six limit mutants are each refuted: (31, 64), (33, 64), (32, 63), (32, 65), (0, 64) and
  (32, never).

Physical layout (capacity, head, node count) is recorded in `cases.tsv` but not modeled. It
follows the standard library collections and is not claimed equal.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 16 (32 windows) |
| Target code | 33 functions, 3,291 distinct instructions; `0x44896f0` 284, `0x3cd6230` 165, `0x3cd2dd0` 159, `0x4548860` 71, `0x370e6a0` 45, `0x3880090` 61, `0x3db76c0` 88, `0x390e190` 148, `0x3674670` 162, `0x5b015a0` 144 |
| Static checks | 22 byte facts, 15 FDEs |
| Controls | 6 of 6 detected; 6 Rust limit mutants refuted |
| `outputs_sha256` | `3a978c069f6dacdb0f568047050383bfe359665f4c9ae3714eef401dad267942` |
| `cases.tsv` SHA-256 | `9edc5ecb9095d47782c91cea4050f474dd27770f16d29e158404a7d29034a672` |
| Rust | `window_shapes_emulation` 3/3; `node115-fees` all tests pass |

No progress gate is requested. This is not a binary-equivalence claim.

Unresolved:

- Trees of height 2 or more, splits that reach the root, and removal paths were not run.
- Lane overflow and allocation failure were not run.
- The allocator entries are hooked, so jemalloc itself is not interpreted.
- The `0x3cd6230` result handle (tag word 1 = occupied, 0 = vacant) is read only through
  `0x3f18230`.

Next question: wire `selection.rs` and `daily_credit::day_entry` into `src/hl-node/src/trades.rs`,
so that the rates of a fill come from the 14-day lanes the writer produces.
