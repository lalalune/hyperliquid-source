# RE-007 #3916 · The maps and sets of `Clearinghouse` at 1, 2, 20, 21, 64 and 65 entries through #115's reader and writer

- Component ID: risk (Clearinghouse state). Follow-up to
  [clearinghouse-collection-order](../RE-007-i3916-clearinghouse-collection-order-115/)
  (merged PR #19443), which ran at most seven entries and left the longer
  paths as not run.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `4878b06ea4` (main of 2026-12-25).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  Which functions are entered is an observation; what they are for is not
  claimed except where an earlier packet read them. No function body is
  claimed equal and nothing in `src/` changes.
- Scope included: the reader `0x1beb080` and the writer `0x4481380` on what
  it returns, with 134 functions entered on these inputs that the earlier
  packets of this series do not list (135,142 bytes; listed with their ends
  in `verify.py`). The 16 maps and 2 sets of collection-order. Excluded:
  the two lists, `user_states`, `Hip3`, more than 65 entries, the functions
  the writer enters. The binary was parsed and interpreted, never executed.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| [margin-table-snapshot-load](../RE-007-node115-margin-table-snapshot-load/) | for the margin-table builder `0x2da0cd0`: a sort `0x26c7270` for 2 to 20 entries and another from 21, a flat map `0x24d49f0` up to 64 entries and a tree `0x23aa350` above; read statically, run on 8 id lists | the same three sizes found by running, for this map and 15 more, with the functions each enters |
| [foundation-map-bulk](../RE-001-node115-foundation-map-bulk/) | the builder `0x2da0580`: no sort below two rows, insertion sort `0x26c9cd0` for 2 to 20, drift sort `0x36e3d30` above, equal neighbours refused, a flat form up to 64 rows and a tree `0x23af470` above | the same functions met at the same sizes from the whole reader, for the three maps that use them |
| [user-value-d](../RE-008-user-value-d-115/) | the collector `0x2dac950`: sort `0x26cb7a0` below `0x15` entries, the result built through `0x24d5580` up to `0x40` entries | both functions met at those sizes for `daily_exchange_scaled_and_raw_vlms` |
| [dex-cap-tree](../RE-010-dex-cap-tree/), [btree-owned-values](../RE-002-node115-btree-owned-values/), [foundation-map-promotion](../RE-001-node115-foundation-map-promotion/), [last-row-2db01c0](../RE-001-node115-last-row-2db01c0/), [cancel-routing](../RE-010-cancel-routing-115/) | name `0x1d0f560` (bulk push), `0x1d445e0`, `0x26c6b90` (a sort of 16-byte rows), `0x26c9cd0`, `0x1cb5110` | the size at which the reader first enters each |
| clearinghouse-collection-order | order and repeated keys at up to seven entries; five builder loops | the sizes above seven |

So the pattern (a short sort from 2, another sort from 21, a flat form up
to 64 and a tree above) is on main for three builders, read statically.
This packet finds it by running in all 16 maps. Of the 153 functions in
its table, 12 appear by address in a README on main; 141 appear in none
(searched by address in the READMEs only, not in the byte catalogue).

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-clearinghouse-collection-sizes-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-clearinghouse-collection-sizes-115/offline.log -
python3 tests/test_clearinghouse_collection_sizes_115.py
```

Needs Python 3; no network. About one minute for the verifier, two for
the test.

## Method

Each of the 18 collections is given 1, 2, 20, 21, 64 and 65 entries with
keys in a fixed order that is not theirs. For every input the packet
records what the reader returns and the set of functions the reader
executes in. Comparing the sets of neighbouring sizes gives, per
collection, the functions entered for the first time at 2, at 21 and at
65 entries, and those entered at 64 and no longer at 65. That table is
typed into `verify.py` and every run must reproduce it.

`vectors.tsv` holds, per input: the collection, the size, the SHA-256 and
length of the input, the outcome, the SHA-256 of the bytes written with
names, the result of reading them again, and the number of functions
entered. The inputs are rebuilt by `verify.py`; they are not stored.

## What #115 does

- All 108 inputs are read, written by key, and read again to the same
  bytes with names and without. The rule of collection-order holds up to
  65 entries.
- The 16 maps change what they enter at exactly the three sizes
  margin-table-snapshot-load read in `0x2da0cd0`:

| Size | Maps | Functions first entered, per map | Distinct over all maps |
|---|---|---|---|
| 2 | 16 | 1 | 11 |
| 21 | 16 | 4 or 5 | 55 |
| 65 | 16 | 6 to 8 | 78 |
| 64 but not 65 | 8 | 1 | 8 |

- The 2 sets enter one more function at 2 entries (`0x1cb5110`, both) and
  nothing new at 21 or 65, although they come back by key at those sizes
  too: they are put in order another way than the maps, which this packet
  does not read.
- 8 maps have a function entered at 64 and not at 65 (for two of them the
  flat builders named above). The other 8 have none; whether they have a
  flat form built without a call is not known.
- 28 of the functions are entered by more than one collection; `pmpo` and
  `pmep` share all of theirs, as do `override_max_signed_distances_from_oracle`,
  `isolated_external` and `isolated_oracle`.
- Seven mutations of length comparisons (the immediate made `0x7f`), six
  in three builders not read before and one in a sort:
  - `cmp ..,0x15` in a builder: at 21 entries the functions first entered
    at 21 are not entered, and the short sort of size 2 is entered
    instead.
  - `cmp ..,0x40` in a builder: at 65 entries the functions first entered
    at 65 are not entered, except one (`0x4359090`, `0x435a870`,
    `0x4359350`). For two builders the function of 64 entries is entered
    instead.
  - That one is called from a function first entered at 21
    (`0x425fb20` for `psro`), after its own `cmp rsi,0x40; jae`. With that
    comparison mutated it is not entered either. So one of the changes at
    65 is a decision inside the longer sort, not the builder's.
  - In all seven the bytes written are the same and one size below nothing
    changes: the thresholds choose how the entries are put in order and
    kept, not what is written.

The table itself is in `offline.log` and `records.json` (`stages`).

## Results

| Measure | Result |
|---|---|
| Inputs | 108, all read and written by key |
| Written results read again, with names and without | 108 of 108 give the same bytes |
| Collections whose table of entered functions is reproduced | 18 of 18 |
| One-byte instruction mutations | 7 of 7 change the functions entered at their size, leave the size below alone, and give the same bytes |
| Other hasher keys; other fill of two record words | same functions, same bytes |
| `tests/test_clearinghouse_collection_sizes_115.py` | 5 tests |

## Limits

- The functions are listed by when they are first entered. None is read
  here beyond the comparisons mutated. What they are is known from main
  for three builders (table above); for the other maps, that the ones at
  21 sort and the ones at 65 build a tree is an assumption by likeness.
- "First entered at 21" compares 20 with 21 only; sizes between 2 and 20
  and between 21 and 64 are not run. A function entered at 65 may also be
  entered for some other reason at a size not run.
- The sets come from the reader's run. What the writer enters is not
  recorded.
- The table was typed in from a run and is then checked; it is not a
  prediction. That every map changes at 2, 21 and 65 was first seen in an
  exploratory run.
- A function shared by two collections may be a helper of the interpreter's
  path through both, or a generic body the compiler merged; not told apart.
- Keys: the numbers 1 to 65, addresses and dates made from them, and the
  oracle key `p` with `Spot` only.
- Modelled, not run: as in clearinghouse-elements.
- `verify.py` loads the verifiers of 17 earlier packets; `records.json`
  holds their SHA-256 (`depends`). `tools/x86_115.py` is not pinned.
- No Rust comparison in this packet. No progress gate is requested.

Next question: read one of the functions first entered at 65 in a builder
other than the margin table's, and say what it builds.
