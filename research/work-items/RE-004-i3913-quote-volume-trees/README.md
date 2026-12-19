# RE-004: Do the #115 fee-quote helpers read a B-tree or empty user volume window the same as a deque?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `e39dc64b08` at packet start (after `../RE-004-i3913-quote-residual-paths`).
- Claim status:
  - **observation**: instruction bytes, node offsets, panic and report locations, and every
    interpreted output in [trees.tsv](trees.tsv);
  - **inference**: the names (window, deque, B-tree, discount, reward);
  - **unresolved**: listed under Results.
- Scope included: the three helpers of the fee quote that sum the user's volume window at user
  record `+0xa0`:
  - `0x3c17390`, the referral discount: cutoff `sum >> 8 <= 0x9502f8`;
  - `0x3c15810`, the referrer reward: cutoff `sum >> 11 <= 0x2e90edc`;
  - `0x3c154d0`, the builder stake reward;
  - and the B-tree step `0x37c6220` they call.

  The earlier corpora (`../RE-010-node115-netting-fees`) lay the window out only as a deque of
  one or two rows. That leaves 23 + 21 + 24 helper instructions unvisited and the tree step not
  run at all.
- Scope excluded: who writes or prunes this window, trees of height 8 or more, and byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-quote-volume-trees/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib quote_
(cd research/work-items/RE-004-i3913-quote-volume-trees && sha256sum -c MANIFEST.sha256)
```

`verify.py` runs the pinned bytes in the interpreter of `tools/risk_position_update115.py`. It
never executes the binary and takes about one second. `--write` regenerates `trees.tsv`.
[offline.log](offline.log) holds all outputs, including the Rust mutants.

## Evidence

### Window layouts (observations)

- **Window header** at user `+0xa0`, four words. If the first word is `i64::MIN` (detected by
  `neg` overflowing, `0x3c173d6`/`jno`), the window is a B-tree with root `+0xa8`, height `+0xb0`
  and length `+0xb8`. Otherwise it is a deque (capacity, buffer, head, length) of 56-byte rows:
  an 8-byte date followed by a 48-byte value.
- **B-tree node** (read from `0x37c6220`):
  - values (48 bytes each) at `+0x000`;
  - parent at `+0x210`;
  - 8-byte keys at `+0x218`;
  - parent index (u16) at `+0x270`;
  - length (u16) at `+0x272`;
  - edges at `+0x278`.

  Leaves are `0x278` bytes and internal nodes `0x2d8`. The step returns (key pointer, value
  pointer). The front handle is lazy: tag, node (0 = not yet descended), root, height, index, and
  the remaining count at `+0x40`.
- **What the helpers sum.** Each helper sums the first word of every value in the window,
  saturating (`add`/`jb`, report at `l1/src/qtys/impl_ntl.rs:682:1`, `0x646e990`). It does not
  select by date. The other 40 bytes of each value (filled with `0x5a` here) do not affect any
  result.
- **The builder helper `0x3c154d0`** computes the same sum but discards it. Only its overflow
  reports remain, and its result never depends on volume.
- **No root.** With no root, all three helpers pass a remaining count of 0 (`mov rdi, rcx` with
  root = 0 at `0x3c173e4`), so a stored length is ignored.

### Interpreted observations (73 cases)

- **Layouts.** Ten row sets run through the full quote `0x3c15ba0`: 1, 3, 11, 13, 17, 23 and 40 rows,
  including both cutoff edges and saturating sums. Each runs as a deque that wraps around its
  buffer and as a B-tree (height 0 up to 11 rows, height 1 above that). Each layout is run
  without a builder, with a builder (level 2), and in mode 1. Empty windows of both kinds also
  run.
- **Representation independence.** All 35 tree and empty-tree cases give the same quote as
  their deque twin. The window bytes and header are unchanged after every run.
- **Cutoffs.**
  - Discount: the row set summing to `(0x9502f8 + 1) * 256 - 1` keeps the discount (debit 2,375).
    One more unit drops it (debit 2,500).
  - Referrer reward: `(0x2e90edc + 1) * 2048 - 1` keeps the reward (625). One more unit gives a
    present referral of 0.
- **Saturation.** A sum that saturates removes both the discount and the reward. Every helper
  call reports once per carrying addition. With 17 rows, for example, 3 helper calls × 15 carries
  give 45 reports.
- **Builder helper branches** the earlier corpora left:
  - an unknown builder (the lookup returns null, so level 0): no reward, and the referral runs;
  - a builder tier whose discount is exactly 0.0 (`0x3c155cc`): no reward.
- **Corrupt trees** (controls on the step's own checks). A stored length one above the row count
  runs the step past the last leaf. The `Option::unwrap` of the parent then panics through slot
  `0x64df830` (RELATIVE `0x1680c10`), at
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs:534:47`.

### Coverage

| Function | Earlier corpora | With this corpus |
| --- | --- | --- |
| `0x3c154d0` builder reward | 182 / 205 | 204 / 205 |
| `0x3c17390` discount | 112 / 133 | 131 / 133 |
| `0x3c15810` referrer reward | 207 / 231 | 226 / 231 |
| `0x37c6220` B-tree step | 0 / 127 | 91 / 127 |

`verify.py` requires the unvisited set to equal this list:

- `0x3c1571e`, `0x3c17504`, `0x3c15981`, `0x37c6313`: alignment padding after an unconditional jump.
- `0x3c17502`, `0x3c1597f`: the exit taken when a deque row pointer is null.
- `0x3c15885..0x3c15891`: the referrer helper's own lookup of the user fails. Its caller
  `0x3c15ba0` has just found that key at `0x3c162df` (the lookup is a map read), so this branch
  is not reachable from this caller. Other callers (`0x3c16680`) are not checked.
- `0x37c62ab..0x37c62ec`, `0x37c6418..0x37c6425`, `0x37c639c..0x37c63ef`: the descent loops
  unrolled eight levels at a time. They need a tree of height 8 or more, which would be at least
  2·6^7 rows.
- `0x37c6437`, `0x37c6446`: `ud2` after the two panics.
- `0x37c6439..0x37c6440`: the `navigate.rs:161:36` panic for a step with no root and rows
  remaining. The helpers rule this out by passing 0 rows when there is no root.

### Controls

Each of 9 one-byte mutations changes a recorded output:

- the three tree tests (`0x3c173d9`, `0x3c15852`, `0x3c1560f`);
- the node length, parent and parent-index offsets (`0x37c624e`, `0x37c6323`, `0x37c6336`);
- the value stride, 48 → 24 (`0x37c6402`);
- both cutoffs lowered by one bucket (`0x3c17567`, `0x3c15a18`).

`verify.py` also checks:

- the FDE and SHA-256 of `0x37c6220`;
- 12 byte facts;
- the three direct calls to the step;
- both panic call sites with their locations;
- the three report sites with their location.

## Implementation and comparison

The existing Rust quote is unchanged. It sums `BTreeMap<u64, u64>` per user with
`saturating_add` and has no layout. The new test `quote_volume_window_layouts_match_the_interpreted_target`
in `src/action-dispatch/src/fees/quote_tests.rs` checks the following:

- It replays the 71 returning cases with the rows as one map. Debit, rebate, trial, distribution,
  referral and builder amount are equal in all 71.
- Reports occur exactly in the 12 cases whose sum overflows u64, and all at `0x646e990`.
- The 2 panics are the corrupt `tree+1` windows, which a Rust map cannot represent.

Four Rust mutants are each refuted:

- the window sum wraps;
- only the last 14 rows are summed;
- the discount cutoff is exclusive;
- the reward cutoff is inclusive.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 73 (71 return, 2 panic), 147,153 interpreted steps |
| Layout twins equal | 35 / 35 |
| Rust replay | 71 / 71 equal; 12 / 12 report placements |
| Controls | 9 / 9 instruction mutations; 4 / 4 Rust mutants |
| `trees.tsv` SHA-256 | `138a8d63da75577f6c02770f43b6764d2c89ec203a37c89ac7e32fd8a5a505f0` |

No progress gate is requested. This adds no byte window and is not an identity claim.

Unresolved:

- Nothing here shows which writer turns this window into a tree, or at what size. The 56-byte
  rows are not the 24-byte windows of `../RE-004-i3913-volume-writer-window-shapes`.
- Because the helpers sum every row, any limit to 14 days must come from whoever prunes the
  window. That writer is not identified here.
- The Rust quote does not emit the overflow reports.
- Trees of height 8 or more were not built.

Next question: find the writer and pruner of the user window at `+0xa0`, and check whether it
keeps only 14 days.
