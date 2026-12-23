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

## Through the end of the phase (`--through`)

The same 49 cases run on from the settlement to `0x54aa9df` (end of the
distribute_funding phase). What is cut, by assumption:

* `0x44770f0` (GOT `0x64e78a8`) and `0x51fc8f0` (GOT `0x64ebc58`) are cut
  at their entries: the arguments are recorded and they return at once,
  so whatever they write is absent. Running `0x44770f0` reaches the rayon
  pool set-up (`getenv("RAYON_NUM_THREADS")` from `0x5c8198d`).
* The phase timer `0x51eaff0` and the record through GOT `0x64e1010`
  (`0x54aa9a2..0x54aa9c2`) are skipped: the metric handle's one-time
  set-up also reaches `getenv`. The byte lock around them is executed.

Result (`distribute.log`, vectors
`src/exchange/tests/data/distribute_funding_through_115.tsv`): in all 49
cases the target calls `0x44770f0` once, with the clearinghouse of dex 0
and byte 0, then `0x51fc8f0` once, with exchange `+0x7c0` as its first
argument. Afterwards every sample entry of the row has length 0. This
includes keys the row never queried. Capacity and pointer are kept (the
capacity is the one the world built). The run passes the lock sites
`0x54aa79d` and `0x54aa9c6`. The lock at `0x54aa712` is not passed. Inferred,
not traced: in a fresh world the one-time initialisation path runs first.
`distribute_funding_phase_end_matches_the_target` checks this against
`Exchange::begin_block_with_funding`: one settlement call per paired row,
and `funding_samples` keeps its keys with every vector empty.
`edited_through_vectors_are_detected` changes one length to 1, then adds
a second settlement call, and each edit makes one line fail. Controls
(`distribute.log`): inverting `0x54aa2da` (ring capacity 0) changes 7 of
the 9 cases with samples, `0x54aa366` (ring kind) 9/9, `0x54aa376` (end of
ring entries) 9/9 and `0x54aa293` (map word against 1<<63) 7/9.

Not compared: the contents of the settlement (`0x44770f0` and
`0x51fc8f0` are not run), the B-tree form of the sample map (only the
ring form is built), more than one dex, and the timing table.

## Two and three dexes, unequal row counts (`two.py`)

`two.py` builds one to three clearinghouses (stride 0x510 at exchange
`+0x1338`, count `+0x1340`; slot 0 is the guard world's clearinghouse,
the others zeroed apart from item count `+0x10`, dex `+0x50` and the
excluded tree `+0x4c8`) and one to four funding rows (stride 0x200 at
`+0x4638`, count `+0x4640`), and runs to `0x54aa9df` with the settlement
cut as above. 20 cases (4 named, 16 from seed `0x54aa16d`); 9 have a row
count different from the dex count (`two.log`).

Observed: the rate map is filled for the paired rows only, in row order;
keys from 10000 up are never reported missing; each paired dex is
settled once, in index order, and `0x51fc8f0` is called once after each
(34 settlements in all); every sample vector of a paired row ends at
length 0, while an unpaired row keeps its lengths; with unequal counts
the diagnostic `0x4524e40` is called twice (stubbed, counted; one call is
the check at `0x54aa16d..0x54aa189` before the settlement loop, the other
presumably the same check before the rate loop) and the smaller count
is used. `distribute_funding_two_dexes_match_the_target` checks the rate
map, the missing keys, the settlement order, the call count and the
lengths against `begin_block_with_funding` with a main dex and HIP-3
dexes for all 20. The two diagnostics have no Rust counterpart (its
comment assumes they return normally); the test checks their count from
the vectors only. `edited_two_dex_vectors_are_detected` swaps the
settlement order, sets a paired row's length to 1 and an unpaired row's
to 0, and each edit makes one case fail. Inverting `0x54aa17b` (counts
equal), `0x54aa1ac` (no paired rows) or `0x54aa203` (end of the paired
rows) changes all 4 named cases.

## The B-tree form of the samples (`btree.py`)

The sample map of a funding row at `row+0x138` has two forms. The ring
above is used when that word is a capacity; when it is `1<<63` the map is
a B-tree with root `+0x140`, height `+0x148` and length `+0x150`. Node
layout as read at `0x54aa3a8..0x54aa560`: parent `+0`, keys from `+8`,
values (capacity, pointer, length) from `+0x60` with stride 24, parent
index (u16) `+0x168`, length (u16) `+0x16a`, edges from `+0x170`.
`btree.py` runs the 49 cases of `distribute.py` plus six wider maps (9 to
40 keys) with the samples in this form: 43 trees of height 0, 10 of
height 1 and 2 of height 2. For all 55 the rate inserts and missing keys
equal those of the ring form, and every sample vector ends at length 0
with its capacity kept (`btree.log`). Rust has a single `BTreeMap`; the
Rust test `distribute_funding_btree_form_matches_the_target` checks the
vectors with the same checker as the `--through` vectors, and
`edited_btree_vectors_are_detected` fails on a length left at 1 and on a
second settlement. Inverting `0x54aa293` (form), `0x54aa3b3` (ascend past
a node's last key) or `0x54aa4c6` (descend to a leaf) changes 12, 11 and
11 of the 12 cases with internal nodes. Not covered: trees the node's own
`BTreeMap` code built (the trees here are built by `btree.py` to the
layout above).

## Limits

* Inferred, not proved: where the samples live. The target reads them from
  the funding row (`rdi = row+0x18`); Rust keeps them on the clearinghouse.
  With one dex and one row the two are the same input.
* Not run here: the settlement `0x44770f0` (covered on its own by
  [RE-010-node115-exchange-funding](../RE-010-node115-exchange-funding/))
  and `0x51fc8f0` (run on its own in
  [RE-008-node115-begin-block-funding-events](../RE-008-node115-begin-block-funding-events/)),
  which are cut in the `--through` run, and the phase timer record. Only one dex and one
  row outside `two.py`; the key overflow paths are not reached.
  Rate, clamp and multiplier maps with two or more entries (hashed lookup)
  are not used.

## Static reading of the rest of the phase (written before the `--through` run)

Read from the capstone disassembly of `0x54aa129..0x54aa9df` (the commands
are in `static.sh`, its output in `static.txt`). These are observations of
the instructions, not of a run:

* `0x54aa129..0x54aa13e` moves the 32-byte rate map from stack `+0x60` to
  `+0x250` (the `r8` of the settlement). `0x54aa162` frees the missing-key
  vector (size capacity times 8) before any settlement.
* `0x54aa16d..0x54aa1a5` compares the row count `+0x4640` with the dex count
  `+0x1340` again, calls the diagnostic `0x4524e40` (level 5) if they
  differ, and continues with the smaller count.
* Per dex `i`: `0x44770f0(rsp+0x470, CH_i, byte [rsp+0x3b8], 12-byte time
  copy, rate map)` at `0x54aa241`, then `0x51fc8f0(exchange+0x7c0, time,
  rsp+0x470, CH_i)` at `0x54aa26d`. Then (`0x54aa27f..0x54aa560`) every
  sample vector of funding row `i` gets length 0: ring entries (key,
  capacity, pointer, length) through both ring slices, or B-tree values
  (capacity, pointer, length at node `+0x60`, stride 24) in key order;
  capacity and pointer are kept. This is the order Rust uses (settle, then
  clear the sample vectors of that row) and its "length only" reset.
* After the loop `0x54aa564..0x54aa664` drops the rate map. `0x54aa66b`
  (`Instant::now`) and `0x5c84210` give the phase's elapsed time as a
  double. `0x54aa6fe..0x54aa9c6` takes a byte lock (`lock cmpxchg` at
  `0x54aa712`, slow path `0x5bb59d0` with 1e9 ns at `0x54aa7bb`; after the
  one-time initialisation `0x5c87d50` the same lock at `0x54aa79d`), copies
  the phase name, finds or inserts it in a B-tree of names (node keys at
  `+0x1a28`, count `+0x1b32`, edges `+0x1b38`; compare `0x64dfb50`),
  records the elapsed time through `0x1547530`, and releases the lock at
  `0x54aa9c6`. Inferred: a process-wide timing table per phase name. It
  writes no exchange field, so Rust has nothing to match there.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-distribute-funding/distribute.py --check --through --controls
python3 -B research/work-items/RE-008-node115-begin-block-distribute-funding/two.py --check --controls
python3 -B research/work-items/RE-008-node115-begin-block-distribute-funding/btree.py --check --controls
python3 -m unittest tests.test_distribute_funding_115
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test distribute_funding_115
```
