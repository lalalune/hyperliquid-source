# RE-004: machine replay of the #115 side-two queue push `0x24b96e0` against `enqueue_side_two`

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `e9802ee72`. No reference source.
- Claim status: observation for the FDE extents, anchors, slot relocations and every
  interpreted result. The names "queue", "heap" and "grow" and the field roles (key,
  time, account) are inferences carried over from `quantity-schedule`.
- Scope included: interpretation of `0x24b96e0` from its entry to its `ret`. The
  grow helper `0x43bbc60` (slot `0x64e5c18`) runs from its own bytes. Together that
  is 145 of 151 instructions and 508 of 546 bytes. On the crate side:
  `enqueue_side_two`, introduced in `70afc0fe3` from a static reading
  (`../RE-004-node115-spot-amount-batch-handoff/quantity-schedule`).
- Scope excluded:
  - The allocation call `0x43bd550`, stubbed to return a fresh buffer holding a
    copy of the old rows.
  - The libc `memcmp` import, stubbed with standard semantics.
  - Allocation failure and every progress gate.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data and is unchanged.
Observed versions: Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-heap-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and the vectors
cargo +1.95.0 test --offline --locked --manifest-path $c --test heap_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test heap_vectors
python3 -B $p/controls.py         # eight planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 3 s and is deterministic (seed 3908, 2,048 cases). Before
interpreting, it checks:

- the input digest and the exact FDE extents `[0x24b96e0, 0x24b989e)` and
  `[0x43bbc60, 0x43bbcc4)`;
- 30 byte anchors;
- the RELATIVE slot `0x64e5c18 -> 0x43bbc60`;
- that slot `0x64dfb50` is the `R_X86_64_GLOB_DAT` import of `memcmp`.

`offline.log` holds the observed output.

## Evidence

Observed behaviour, with the queue at the first argument as {cap, ptr, len} and
40-byte rows (key u64, then date, seconds and nanoseconds u32, then a 20-byte
account):

- `len == cap` (`0x24b96f8`) calls the grow helper, which sets the capacity to
  `max(2 * cap, 4)` (`0x43bbc6d..0x43bbc7b`) and requests alignment 8 and row size
  40. In all 1,039 such cases it was called exactly once, and only then.
- The new row is stored at index `len`, `len` is incremented, and a copy of the row
  moves up from there. The parent is `(pos - 1) >> 1` (`0x24b9795`). The parent row
  moves down only while it is strictly greater (`jle` at `0x24b97c5`). The new row
  is written where the loop stops.
- The comparison is lexicographic over the whole row, in this order:
  1. the signed date word (`setl`/`setg`);
  2. unsigned seconds;
  3. unsigned nanoseconds;
  4. the 20 account bytes through `memcmp`;
  5. the unsigned key.

  This makes the queue a minimum heap on (time, account, key).

Uninterpreted ranges, 38 bytes in all:

- `[0x24b97f4, 0x24b9800)`: alignment padding.
- `[0x24b9806, 0x24b9810)`: a `jmp` that cannot be reached, plus padding. After
  unequal dates, exactly one of `setl`/`setg` is set, so the ordering is nonzero.
- `[0x43bbcb4, 0x43bbcc4)`: the allocation-failure path of the grow helper.

`verify.py` requires exactly these gaps.

## Implementation and comparison

There are 2,048 cases.

- Queue sizes are 0–6 in 60% of cases and 7–40 otherwise, with capacity n, n+1 or
  n+3. 1,039 cases are full and grow, including from capacity 0.
- Rows are drawn from pools. Dates are i32::MIN, -2, -1, 0, 1 and i32::MAX. Times
  are 0, 1, 999,999,999, 2^31 and u32::MAX. There are four accounts, differing in
  the first or the last byte and including bytes 0x7f/0x80. Keys are 0, 1, 2^63 and
  u64::MAX.
- In half of the cases, rows have only two seconds and two nanosecond values on one
  date, so ties reach `memcmp` (510 cases) and the key (230 cases).
- 512 cases start from unordered rows, which checks the exact comparison path and
  not only the heap result. The new row moves in 958 cases and reaches the root in
  343.

`tests/heap_vectors.rs` builds each queue with `Vec::with_capacity(cap)`, calls
`enqueue_side_two`, and compares every row with the native result. It also checks
the grow flag and that the Vec capacity equals the native capacity after the call.

Each control must change at least one result:

- byte patches, as (changed results, interpreter errors):
  - date `setl`/`setg`→`setb`/`seta` (516, 0);
  - seconds `seta`→`setb` (481, 0);
  - nanoseconds `seta`→`setb` (236, 0);
  - `memcmp` length 20→19 (36, 0);
  - key `seta`→`setb` (54, 0);
  - minimum capacity 4→5 (271, 0);
- Python spec mutants: unsigned date (516), account ignored (168), key before
  account (121), maximum heap (1,790) and parent `pos / 2` (799);
- `controls.py` plants eight wrong rules in a scratch copy of the crate, and each is
  rejected while the unmodified copy passes. The rules are an unsigned date, ignored
  seconds, nanoseconds, account or key, a maximum heap, a halved parent index and
  the entry left unwritten;
- `corrupted_queues_are_rejected` swaps two different result rows in every vector,
  or changes the capacity where all rows are equal, and every vector is rejected.

The strictness of the stop (`jle` rather than `jl`) cannot be observed in the
output. The ordering covers all 40 bytes, so rows that compare equal are identical.

## Results and limitations

- 2,048/2,048 vectors match the interpreted #115 bytes, and no divergence was found.
  `enqueue_side_two` from `70afc0fe3` reproduces every row, including on unordered
  input. On these vectors, std `Vec` growth gives the native capacity.
- Limits:
  - The allocation and `memcmp` are stubbed.
  - Rows are pool combinations, not decoded production rows.
  - The callers' rows come from `advance_side_two`, which
    `../RE-004-node115-spot-quantity-time-replay` interprets up to this call.
- No compiled-code comparison and no gate requested.
- Next: interpret the removal `0x2d2d020` from its entry and compare it with
  `remove_quantity` and `remove_side_two`.
