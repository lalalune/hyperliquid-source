# RE-001 / #3906: foundation, wave 31: changing or creating a keyed row

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has the
size of the whole FDE and equals it in all bytes outside its operands. 17 of its 21 operands are proven; the four others are listed
below. Its source is `change` in `harness/base/src/change.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x36a1330`, change or create a row | 2,283 | 2,204 | first party |

## What it does

Arguments: an `L1Map` from `u64` to a 0xb0-byte row, the key, a context, an update.

- **Key present.** The update is applied to a copy of the row and the copy is checked. If the check returns any message, the result is
  error 4 and the map is unchanged. Otherwise the same update is applied to the stored row.
- **Key absent.** The update must describe a whole row: both rates, both caps, the four words at row `+0x80`, and a value or a clear for
  `c`. Of `a` and `b`, at least one must be cleared and neither may be left out. The new row is checked in the same way and then stored.
  Anything missing gives error 4.

`a`, `b` and `c` each have three states: keep, clear, set. The other fields are optional values. A row has two buckets of four words;
a new one starts with 0 used and the constant 100,000,000,000,000 in its last word.

Names of functions, fields and types are inferred. What the fields mean is not known.

## What the source form decides

Whether the harness still gives the exact body after one change:

| Change from the harness | Exact |
| --- | --- |
| none, at each unit count from 9 to 16 | yes |
| each unit count from 1 to 8 | no |
| rows declared with `at` after `c` | no |
| buckets that are `Copy` | no |
| options passed to `create` by value | no |
| optional fields assigned directly, or with one conversion instead of two | no |
| `upd.at` borrowed after the update is taken apart | no |
| `insert_entry` always inlined | no |
| `Bucket::new` available to the caller's unit | no |
| only one user of the helpers | no |

The forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no registry entry.
  Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Operands: constants by value, panic locations by file, line and column, callees by their own bodies outside their operands or by a
  registered body.

**Not proven**, because the harness body of the callee differs from the node's:

| At | Destination | Callee |
| --- | --- | --- |
| `+43` | `0x3cc6ac0` | map entry lookup |
| `+1063`, `+1992` | `0x369f950` | the row check; only its signature is modelled, the body here is a stand-in |
| `+2104` | `0x3f1a150` | `VacantEntry::insert_entry` |

`harness/base/src/l1_map` is taken from `src/node115-base/src/l1_map.rs`. Build devices, not claims about the node: the unit count,
`keep`, the second user `change_2`, and `#[no_mangle]` on `Bucket::new`, which stands for a function in another unit. No component gate
changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
