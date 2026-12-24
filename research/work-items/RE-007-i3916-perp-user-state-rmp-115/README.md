# RE-007 #3916 · The MessagePack bytes #115 writes for `user_states.user_to_state`

- Component ID: risk (Clearinghouse state). Follow-up to
  [open-order-tracker-field](../RE-010-i3919-open-order-tracker-field-115/)
  (merged PR #18915), which replayed another field of the same Clearinghouse
  writer and named a non-empty `user_to_state` as its next question.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `d6ca3ad57d` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted vectors.
  The Python model and the Rust types in `model/` are validated against
  those vectors only. No function body is claimed equal and nothing in
  `src/` changes.
- Scope included: the list writer `0x416a630..0x416a949`; its one call in
  the MessagePack Clearinghouse writer `0x4481380`, at `0x4481537` with
  `lea rdx,[r15+0x60]` (`0x44814d9`) and the name `user_to_state` written
  before it; the pair writer `0x41c1fc0..0x41c2297`; the value writer
  `0x3bea4b0..0x3beabf5`; and the 34 functions they enter on these states
  (`records.json`).
  Excluded: rows with positions or daily volumes (see Limits), the JSON twin
  `0x3beac00`, every reader, and the other fields of the Clearinghouse. The
  binary was parsed and interpreted, never executed.

`0x3bea4b0` is listed without an owner or a compared body in
[remaining-owners](../RE-002-i11389-remaining-owners/) (`callers-only`) and
[vendored-crates-owner-evidence](../RE-001-node115-vendored-crates-owner-evidence/)
(`undecided`).

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-perp-user-state-rmp-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-perp-user-state-rmp-115/offline.log -
```

`--target-only` skips the Rust comparison. Needs Python 3 and Rust 1.95.0; no
network.

## The row

`0x416a630` reads the row pointer at `+0x8` and the row count at `+0x10` of
its argument and walks rows of `0x98` bytes in memory order. The row offsets
agree with what the reader `0x4483bb0` uses in
[perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/) (positions at
`+0`, address at `+0x80`).

| Offset | Field | Written as | Left out when |
|---|---|---|---|
| `+0x80` | address, 20 bytes | text `0x` and 40 hex digits (`d9 2a …`) | never |
| `+0x48` | `u`, signed 64-bit | shortest signed integer (`0x3d50f20`) | zero |
| `+0x00`, `+0x20` | `p`: positions and a count word | struct of `p` and `n` (`0x42065d0`) | no positions and count zero |
| `+0x28` | `D`: daily volumes | not run (`0x414df50`) | empty |
| `+0x68`, `+0x6c`, `+0x70` | `l`: date word, seconds of the day, nanoseconds | text (`0x419a5c0`, `0x41b0e20`) | date word `0xf6401a` and both other words zero |
| `+0x50`, `+0x58` | `S`: two unsigned 64-bit words `s`, `r` | struct, each word left out when zero (`0x3675580`) | both zero |
| `+0x60` | `r`, unsigned 64-bit | shortest unsigned integer | zero |

- A user is the pair `92`, address, value. The list starts with `90`+count,
  or `dc` and a two-byte count from 16 users.
- The value starts with `90`+k without names and `80`+k with names (writer
  byte `+0x1b`), where k counts the fields written. A row with every field
  left out is `90` / `80`. Names are the single letters above.
- `0xf6401a` is the word chrono keeps for 1970-01-01 (year 1970, day 1, year
  flags `0o12`), so `l` is left out exactly at 1970-01-01T00:00:00. The
  instructions `0x3bea549..0x3bea56e` xor the date word with that constant,
  or in the two other words and test the result for zero; no niche or tag is
  tested. Inferred from that: the field is a `NaiveDateTime` left out when it
  equals its default, not an `Option`.
- The text of `l` is `YYYY-MM-DDTHH:MM:SS`, then nothing, 3, 6 or 9 digits of
  the fraction. A fraction of 10^9 or more prints second `60`. Years outside
  0..=9999 carry a sign (`+10000`, `-0001`).

## Without names, different rows share bytes

Fields are left out by position, so without names the reader cannot tell
which field a value belonged to. In the vectors, 22 groups of different rows
have the same bytes, for example:

| Rows | Bytes of the value |
|---|---|
| `u = 1`, `r = 1` | `91 01` |
| `p.n = 1`, `S.s = 1`, `S.r = 1` | `91 91 01` |

With names the rows of each group all differ (checked). Which form #115 uses when it writes a
Clearinghouse was not traced here.

## Results

| Measure | Result |
|---|---|
| States, each written without and with names | 148 |
| List bytes of `0x416a630` equal the Python model | 148 of 148, both forms |
| Each row's value through `0x3bea4b0` alone equals the model | 195 of 195 rows, both forms |
| Derived `Serialize` with rmp-serde 1.3.0 (`model/`) gives the same bytes | 148 of 148, both forms |
| One-byte instruction mutations detected | 13 of 13 |

The states: every field at its integer boundaries (20 signed values for `u`,
12 unsigned values for each of `p.n`, `S.s`, `S.r`, `r`), 40 dates and times,
the 32 ways of writing or leaving out `u`, `p`, `l`, `S`, `r`, and lists of
0, 2, 3, 15, 16 and 17 users whose addresses are not in order.

Mutations: the date constant, the six tests that leave a field out, the name
bytes `u`, `p`, `l`, `S`, `r`, and the test that picks a map or a list
header. Twelve change the bytes. Inverting the test for `D` makes the writer
call the daily-volume list writer, which is outside the listed functions, so
that run stops.

The Python model in `verify.py` was written from the MessagePack format and
chrono's printing rules before the first run; dates use this file's own
calendar arithmetic.

## Limits

- Positions (`p.p`, element writer under `0x42065d0`) and daily volumes
  (`D`, `0x414df50`) are empty in every row. `p.n` is set with no positions
  only to reach the test that leaves `p` out; no #115 function is claimed to
  store such a row. The name byte `D` at `0x3bea736` is never written here.
- Rows are written into the interpreter's memory. Which #115 functions store
  each field was not traced.
- `model/` types only what the vectors hold; `NoRows` stands in for both
  collections. It is a comparison of bytes, not of compiled bodies.
- The output buffer is preallocated and never grows, and the error exits are
  not run. `0x43bd910` and `0x43bd550` do run, for the temporary text of
  `l`: it is built in a block the modelled allocator hands out, grows and
  takes back, and the check is that every block is returned.
- Writer bytes `+0x1a` and `+0x1c` are zero in every run. `0x41c1fc0` tests
  `+0x1c` against 2 before it writes `92`; that arm is not taken.
- Lists of 65536 users or more (`dd`) are not run.
- No progress gate is requested.

Next question: rows with positions, through `0x42065d0` and the position
layout the fill path writes.
