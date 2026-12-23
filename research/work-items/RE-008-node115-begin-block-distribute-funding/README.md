# RE-008 #3919: node #115 begin_block 0x54a9c70, the distribute_funding row loop with funding rows at +0x4638

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #3919. This changes no acceptance gate.

`distribute.py` calls `begin_block` `0x54a9c70` from its entry in
`tools/x86_115.py`, with `distribute_funding` due, and lets it run up to the
first per-dex settlement call `0x44770f0`. It is the follow-up of
[RE-008-node115-begin-block-funding-guards](../RE-008-node115-begin-block-funding-guards/),
which stopped at the guard.

## Method

The world, clock stub and period fields are those of the guard packet
(engine-copy layout: exchange fields from `0x7c0` moved by `+0xb70`).
Added state: one funding row of 0x200 bytes at exchange `+0x4638`/`+0x4640`
and the dex clearinghouse's item count `+0x10`, dex index `+0x50` and
excluded-key set `+0x4c8` (a one-node B-tree). The row is laid out as
[RE-014-funding-rate-value-115](../RE-014-funding-rate-value-115/) describes
the owner `o` of the rate body `0x44d8590`, with `o = row + 0x18`: maps at
`o+0x48` (multiplier), `o+0x90` (interest), `o+0xd8` (clamp), each empty or
with one entry; the sample ring at `o+0x120`; the default clamp at
`o+0x140`. Every instruction from the entry to the stop is the target's,
including `0x44d8590`, the deque search, the rate-map insert `0x4dcf640`,
the vector growth `0x5962380` and the excluded-set walk.

Recorded per run: each `(key, rate bits)` at entry to `0x4dcf640` (`rsi`,
`xmm0`), and the missing-key vector (stack `+0x2f0`: capacity, pointer,
length) when the row loop exits at `0x54aa129`. It is released before the
settlement; read at `0x44770f0` it holds the allocator's poison, which is how
the first probe failed.

## Observations

* Loop count = min(rows at `+0x4640`, dexes at `+0x1340`) (`0x54a9f6b..`).
  Per dex, index `r13` runs below the clearinghouse `+0x10`; the key is
  `[CH+0x50] * 10000 + r13` with overflow checks (`0x54aa044`, `0x54aa050`).
* The rate comes from `0x44d8590(row+0x18, key)`. A result other than 1 gives
  rate 0.0 (`0x54aa06e`); the key is then pushed to the missing vector only
  if it is at most `0x270f` (`0x54aa078`) and not in the excluded set
  (`0x54aa081..0x54aa0f9`).
* Every key is inserted into the rate map, also the ones with rate 0.0.

## Result

49 cases (9 named: present, absent and empty sample vectors, exclusions,
dex 1 keys from 10000, maps with one entry, infinite default clamp, signed
zeros; 40 from seed `0x54a9c70`). Every case reaches the settlement;
the missing vectors hold 31 keys in total.
`Exchange::begin_block_with_funding` (`src/exchange/tests/distribute_funding_115.rs`)
with one registered dex, `FundingRow { group: dex, item_count, config,
exclusions }` and the samples in the clearinghouse gives the same rate map
(bits) and the same missing keys, in order, for all 49.

Controls (`distribute.log`): inverting each of four reached jumps changes
the directed cases: `0x54aa06c` (rate present) 8/9, `0x54aa07f` (key above
`0x270f`) 4/9, `0x54aa0d5` (key excluded) 2/9, `0x54aa0b3` (end of node
keys) 2/9. The Rust test also requires a changed exclusion set and a
changed rate bit to fail. `tests/test_distribute_funding_115.py` checks the
manifest and log, reruns every 7th case and the `0x54aa0d5` control.

## Limits

* Inferred, not proved: where the samples live. The target reads them from
  the funding row (`rdi = row+0x18`); Rust keeps them on the clearinghouse.
  With one dex and one row the two are the same input.
* Not run: the settlement `0x44770f0`, `0x51fc8f0`, the sample reset at
  `0x54aa27f`, and the rest of the phase (the `lock cmpxchg` sites
  `0x54aa712`, `0x54aa79d`, `0x54aa9c6` come after it). Only one dex and one
  row; the length mismatch diagnostics and the key overflow paths are not
  reached. Maps with two or more entries (hashed lookup) are not used.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-distribute-funding/distribute.py --check --controls
python3 -m unittest tests.test_distribute_funding_115
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test distribute_funding_115
```
