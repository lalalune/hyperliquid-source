# RE-007 #3916 · User rows read by #115's MessagePack reader of `UserStates` and written back

- Component ID: risk (Clearinghouse state). Follow-up to
  [user-states-round-trip](../RE-007-i3916-user-states-round-trip-115/)
  (merged PR #18999), whose user rows held `u`, `n`, `S` and `r` only.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `4b5bcadd00` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model is validated against those inputs only. No function body
  is claimed equal and nothing in `src/` changes.
- Scope included: the reader `0x1929ae0..0x192cc37` and the list writer
  `0x416a630` run on what it returns, with 59 functions entered on these
  inputs that the earlier packets do not list (68,507 bytes; listed with
  their ends in `verify.py`).
  Excluded: the reader's callers, its second copy, the form without names
  as input, the other five fields of `UserStates`. The binary was parsed and
  interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-user-row-round-trip-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-user-row-round-trip-115/offline.log -
python3 tests/test_user_row_round_trip_115.py
```

Needs Python 3; no network. About 40 seconds.

## Method

The inputs are the bytes with names that three merged packets recorded
from the writer on hand-laid memory:
[perp-user-state-rmp](../RE-007-i3916-perp-user-state-rmp-115/) (148 lists
of users),
[positions](../RE-007-i3916-perp-user-state-positions-115/) (216 rows) and
[daily volumes](../RE-007-i3916-perp-user-state-daily-volumes-115/) (72
rows), plus 17 new ones. Each is put into a `UserStates` with names and
given to the reader. The list writer is then run on the list of users the
reader built, without and with names, and the rewrite with names is read
and written once more.

The model decodes the input, puts positions by asset and days by date, and
encodes it again; it names the inputs it expects to be refused.

## What #115 does

| Finding | Evidence |
|---|---|
| Every accepted input comes back as the model says: 405 byte for byte, 42 in another order | 447 inputs |
| A row with every field (`u`, `p`, `D`, `l`, `S`, `r`) comes back byte for byte | `every field`, also as one of three users. The three packets never combined `D` with `p`, `l` or `S` |
| All 148 lists of perp-user-state-rmp come back byte for byte, those with a time `l` among them | group `row` |
| Positions are kept by asset and daily volumes by date, whatever order the input has | 13 + 17 vectors whose ring lay out of order, and 12 new inputs, two of them with assets up to 2^64-1 and dates from the year 999 on |
| Up to 64 positions or days are kept as a ring; from 65 a tree is built | `cmp r12,0x40` at `0x2dac83d` (positions) and `0x2dac9db` (days), each mutated |
| A repeated asset, date or user is refused with `duplicate key` | 3 inputs; the branches for assets (`0x27df952`) and dates (`0x28198df`) are mutated. For users the mutated branch is the tag match in the table probe of `0x26f1070`, found by comparing the instructions run for an accepted and a refused input |
| A leverage of 0 and a table number `M` of 0 are refused: `invalid value: integer \`0\`, expected a nonzero u32` | vectors `l=C0`, `l=I0`, `M=0` of the positions packet; zero test at `0x3486230` in `0x34861d0`, mutated |
| Reading a rewrite gives the same bytes and the same shape | 447 of 447 |

Two consequences for the earlier packets, which laid memory by hand:

- The 30 vectors with a ring out of key order, and the three with a zero
  leverage or table number, are states this reader does not produce. The
  writer's bytes for them stand; whether other #115 code can build them was
  not traced.
- The writer walks position and day trees with inner nodes that the reader
  built (65 and 200 entries, heights 1 and 2). In the earlier packets the
  day leaf layout was inferred and only one-leaf trees were run.

The text `a nonzero u32` is what the `NonZero` visitor of serde_core 1.0.229
writes (`de/impls.rs:96`), so the leverage number and `M` are inferred to
be `NonZeroU32`. The `model/` of the positions packet types the table as
`MarginTableId(u32)`; that fits the writer and not this reader.

On the form with names:
[abci-state-writer-copies](../RE-009-node115-abci-state-writer-copies/)
matches ten copies of a generic "save a value to a path" routine, called
from `l1/src/abci/state.rs`, against a probe that calls
`rmp_serde::to_vec_named`; its control with `to_vec` does not match. That
points to names in a saved `.rmp` file. Which copy saves the value holding
`UserStates`, and that it reaches the writer `0x4481380`, is not checked
here, and that packet was not re-run.

## Results

| Measure | Result |
|---|---|
| Inputs | 453 |
| Accepted inputs equal to the model, with names | 447 of 447 |
| Bytes without names equal to the vector of the earlier packet | every input of the three packets that comes back byte for byte (403) |
| Refused as the model says | 6 of 6 |
| Rewrites read again | 447 of 447 give the same bytes and shape |
| One-byte instruction mutations detected | 6 of 6: 4 change the inputs they concern, 2 stop the run |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_user_row_round_trip_115.py` | 5 tests |

## Limits

- The reader's record, the thread-local hasher keys and the imports are
  modelled as in user-states-round-trip; no new site was needed.
- No Rust comparison in this packet. The independent side is the earlier
  packets' vectors, which their `model/` crates reproduce with derived
  `Serialize`.
- For the 42 inputs that come back in another order, and the 17 new ones,
  only the bytes with names are checked against the model.
- The model's refusals were written to the reader's output. The rule for a
  table number of 0 was added after the first run failed on vector `M=0`.
- The two mutations found by comparing runs stop the interpreter; they show
  that the branch is on the path, not what it decides.
- Not run: the form without names as input, unknown names, input cut short,
  a position or a day with fields this model does not know.
- No progress gate is requested.

Next question: which #115 functions insert into and remove from a user's
positions, so that the ring order of a live state is shown by the node's
own code and not by its reader.
