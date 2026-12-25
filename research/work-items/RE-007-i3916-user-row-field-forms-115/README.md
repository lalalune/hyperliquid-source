# RE-007 #3916 · What #115's MessagePack reader of `UserStates` takes for each number of a user row

- Component ID: risk (Clearinghouse state). Follow-up to
  [user-row-round-trip](../RE-007-i3916-user-row-round-trip-115/) (merged PR #19010)
  and [user-states-round-trip](../RE-007-i3916-user-states-round-trip-115/)
  (merged PR #18999), which left open why the reader takes a list where the
  number `u` is expected.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `5bb29e9dba` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model is validated against those inputs only. The type names
  are the reader's own error texts; that each is a hand-written visitor is
  an inference. No function body is claimed equal; nothing in `src/` changes.
- Scope included: the reader `0x1929ae0..0x192cc37` and the list writer
  `0x416a630` on what it returns, with 49 functions entered on these inputs
  that the earlier packets of this series do not list (7,724 bytes; listed with their ends
  in `verify.py`). Excluded: the dates, the address, the other five fields
  of `UserStates`, the form without names. The binary was parsed and
  interpreted, never executed.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| [priv-qty-any-num](../RE-004-node115-priv-qty-any-num/) | the number readers `0x33f75a0`, `0x33e97f0`, `0x33ee380` matched as rmp-serde 1.3.0 `any_num` bodies | their outcomes on a user row, per field |
| [assets-priv-qty-serde-errors](../RE-004-i3908-assets-priv-qty-serde-errors/) | the formatters of `invalid value {} for <Type> when visiting ...` | which inputs reach them |
| [position-m-zero](../RE-008-position-m-zero-115/), [position-leverage-nonzero](../RE-008-i3926-position-leverage-nonzero-115/) | `M` and the leverage refuse 0, read statically down to `0x34861d0` | the same through the whole reader, with the upper bound and the other markers |
| [user-value-names](../RE-008-user-value-names-115/) | the `duplicate field` calls of `0x1a212f0` | a repeated name refused, and a control on the test |
| [l1-size-readers](../RE-001-node115-l1-size-readers/) | a list path (`visit_seq`) in the size readers of Book | the list case of `NtliPriv`, `SziPriv` and `NtlPriv` run on these fields |

Not found in a README on main: the list readers `0x23bb7a0`, `0x25cdb80`
and `0x2d114a0`.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-user-row-field-forms-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-user-row-field-forms-115/offline.log -
python3 tests/test_user_row_field_forms_115.py
```

Needs Python 3; no network. About one minute.

## Method

One user row with every field is the base; the reader returns it byte for
byte. Each of its 17 numbers in turn is replaced by 45 forms: 21 integers
from `-2^63` to `2^64-1`, four integers under a longer marker than needed,
`nil`, booleans, texts, lists and structs. 21 more inputs change names. The
input is read; when it is accepted, the list writer is run on the result
and its bytes with names are compared with the row the model expects.

The model sorts the 17 numbers into six kinds and gives, for a kind and a
form, the number read or the refusal: the text, or for the reader's marker
error the marker it holds.

## What #115 does

| Kind | Fields | Integers taken | A list |
|---|---|---|---|
| `NtliPriv` | `u`, `f.a`, `f.o`, `f.c`, `l.I.u` | `-2^63 .. 2^63-1` | first item taken, rest skipped |
| `SziPriv` | `s` | `-2^63 .. 2^63-1` | first item taken, rest skipped |
| `NtlPriv` | `e` | `0 .. 2^64-1` | first item taken, rest skipped |
| usize | `p.n`, the asset of a position | `0 .. 2^64-1` | marker error |
| u64 | `D.a`, `D.c`, `S.s`, `S.r`, `r` | `0 .. 2^64-1` | marker error |
| nonzero u32 | `M`, `l.I.l`, `l.C` | `1 .. 2^32-1` | marker error |

- Every field of a kind gives the same outcome for each of the 45 forms.
- The three quantity kinds name themselves in the refusal: `invalid value
  9223372036854775808 for NtliPriv when visiting u64`, `invalid value -1 for
  NtlPriv when visiting i64`, `invalid length 0, expected i64 for SziPriv`.
  The formatters of these texts are matched in
  [assets-priv-qty-serde-errors](../RE-004-i3908-assets-priv-qty-serde-errors/).
- A quantity given as a list is read from its first item as a plain `i64`
  or `u64`: `[5]`, `[5,6]`, `[5,"zz"]` and `[5,[6]]` give 5, `[]` is refused with `invalid length
  0`, `[2^63]` for a signed kind with `invalid value: integer ..., expected
  i64`, `[[5]]` and `["zz"]` with the marker error. This is what
  user-states-round-trip saw for `u` and did not trace. Inference: the three
  types have a hand-written visitor with a list case. The derived newtype
  in that packet's `model/` refuses the list (`wrong msgpack marker
  FixArray`).
- The plain kinds refuse a list, a text and a struct with the reader's
  marker error (kind 2, the marker kept in it), and `nil` and booleans with
  an `invalid type` text.
- A number under a longer marker than needed (`cf`, `d3`, `d0` holding 5) is
  taken by every kind; `cf` holding 0 is refused by the nonzero kind.
- Names: a name the reader does not know is skipped with its value, in the
  row, the position, the funding, the leverage, a day and `S`. A name given
  twice is refused (`duplicate field`). The leverage takes `C` or `Cross`
  and `I` or `Isolated`; other names, also `c` and `cross`, are refused
  with `unknown variant`. Fields may come in any order.

## Results

| Measure | Result |
|---|---|
| Inputs | 786 (17 numbers x 45 forms, 21 on names) |
| Read, and written back as the model says | 367 of 367 |
| Refused as the model says, text or marker | 419 of 419 |
| One-byte instruction mutations | 11 of 11 change an outcome; 10 change only inputs of their kind |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_user_row_field_forms_115.py` | 5 tests |

The mutated sites, each found by comparing the instructions run for an
accepted and a refused input and then read in the disassembly:

| Site | Instruction | Inputs that change |
|---|---|---|
| `0x33f77dc`, `0x33e9a2c` | `test rcx,rcx; js` on an unsigned number, `NtliPriv` and `SziPriv` | `2^63-1` and `2^63`; 5 and `2^64-1` |
| `0x33ee5cf` | `test rax,rax; js` on a signed number, `NtlPriv` | 5 and `-2^63` under `d3` |
| `0x348eb94`, `0x14b7cb4` | `test rdx,rdx; jns`, u64 and usize | 5 and `-2^63` under `d3` |
| `0x348645c` | `cmp rdx,rcx; jb` in `0x34861d0`, nonzero u32 | 5, 0 and `2^32` under `cf` |
| `0x23bb7b8`, `0x25cdb98`, `0x2d114b8` | the count test of the three list readers | `[5]` and `[]` |
| `0x1a219d5` | the 1 of `cmp qword [rsp+0x1c0],1` in `0x1a212f0` | only `u twice`, which is then read |
| `0x3486237` | `test cl,cl; jne` in `0x34861d0` | every row: each one-byte nonzero number is then refused as 0 |

Correction to user-row-round-trip: its record calls `test r8d,r8d; jne` at
`0x3486230` "the test of a 32-bit number for zero". The two runs compared
there both pass that instruction; the branch that parts them is the `jne`
at `0x3486237`. A one-byte 0 stays refused when that branch is inverted, so
no control here isolates the refusal of a one-byte 0.

## Limits

- The model was written from two exploratory runs before the full run. The
  full run then differed on 18 inputs, all a number 0 that the writer leaves
  out; that rule was added. The refusal texts in the model are typed in
  from the reader's output, so they are not an independent source.
- No Rust comparison in this packet.
- The reader's record, the thread-local hasher keys and the imports are
  modelled as in user-states-round-trip.
- An accepted number is shown by the writer's bytes, so a zero is shown
  only by the field being left out.
- Not run: floats, binary and extension markers, the long forms of list,
  text and struct, the dates and the address, the numbers of
  `asset_to_oi_szi`, a second position, the form without names.
- No progress gate is requested.

Next question: the callers of the reader, to learn which of its two copies
loads a saved state.
