# RE-006: what do node #115 `0x2c6ad70`, `0x55f77c0` and `0x55f8530` do, and do they rebuild exactly?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ 2226c20c8f`
- Claim status: observation (byte comparison) for the three windows; names and field meanings are
  inferences from layouts and call order. No gate is requested.
- Scope: the three complete FDEs below. Excluded: their callers and callees.

## Result

**3 windows / 4,767 B, complete FDEs, 0 non-relocation differences, 4,537 / 4,767 B raw-equal.**
First-party, rustc 1.95.0, ThinLTO, one codegen unit per module.

| Target FDE | Size | Spot books / registry / counter | Book, guard and cancel callees (perp; spot) | Direct caller |
|---|---:|---|---|---|
| `0x2c6ad70` | 1,589 | `+0x3ad8` / `+0x7c0` / `+0xb58` | `0x276e000`, `0x23e5e40`, `0x2c31910`; `0x23e58f0`, `0x2c31ae0` | `0x2704e50` |
| `0x55f77c0` | 1,589 | `+0x4648` / `+0x1330` / `+0x16c8` | `0x5b03a10`, `0x58f7f40`, `0x5573810`; `0x58f7a30`, `0x5573680` | `0x5864a40` |
| `0x55f8530` | 1,589 | `+0x3ad8` / `+0x7c0` / `+0xb58` | `0x5b03ae0`, `0x58f7f40`, `0x55739e0`; `0x58f7a30`, `0x5573bb0` | `0x5866670` |

`0x2c6ad70` and `0x55f8530` have the same body outside relocation fields. `0x55f77c0` differs only in
the exchange field offsets.

## Recovered semantics

`f(&mut exchange, origin, &{&user, &asset, &order_id, &check}) -> Result<(), L1Err>` cancels one order:

1. Decide whether to time the call. Action kinds other than 0, 2, 3, 4, 12 and 14 are always timed;
   those six, and any other origin, ask GOT slot `0x64e1028` with 50.
2. Resolve the asset (GOT `0x64e5b38`) to a perp or spot index. An error is returned as is.
3. Take a timestamp. For spot, if the byte at `+0x4e1c` (`+0x42ac` in the smaller layout) is set,
   return error `0x108` without calling the observer.
4. Find the book: a call for perp, the bounds-checked 0x120-byte array for spot (`books.rs:14:16`).
5. An order id is either a `u64` or a 16-byte client id. A client id is looked up by user
   (`0x4716950`, book `+0x38`) and then by id (`0x4716730`, entry `+0x38`). If either is missing the
   result is error `0xc9` with reason 0 and the asset.
6. If `check` is set, call the book's guard. Any result other than 2 (`None`) becomes error `0xc9`
   with that byte as the reason.
7. Cancel by order id, passing 2 as the last argument.
8. If an observer is installed (`+0x4de8` / `+0x4278`), call its vtable slot `+0x38` with the user,
   whether the cancel failed, and the timestamp. This also happens for `0xc9` rejects.
9. On success add one to a saturating counter.
10. If timed, compute the elapsed time. The value is not used inside this function.

## What the source shape had to get right

These are results about the original source, as far as codegen can show them:

- The origin tag has more than two values: rustc lowers a two-valued tag to `bool`, which tests `edx`
  instead of `dl`.
- The book lookup borrows the user from a named copy that lives to the end of each side. With a by-value
  argument, the tag of the perp reject is folded into the observer branch (26 bytes longer).
- The client-id getter takes the user by value and borrows the id.
- The spot side takes the user by value, the perp side by reference.
- The drop glue of the error type is a separate function with other users, as `0x5630000` is. If it is
  inlined into the `Result` glue, both cleanup pads lose their test for `Ok`.

Several other spellings give the same bytes (`match`, `?` or `ok_or_else` for the missing id; `then` or
`if` for the start time), so those choices are not evidence about the original.

## Limitations

- Callees are placeholders. Call targets and other relocation fields are masked, not proven.
- Not established: what the action kinds are, what reason 1 means, what the resolver and the
  spot byte represent, and why the last cancel argument is 2 (modelled as `None`).
- Only `Reject` and `SpotOff` of `L1Err` are observed here. Its other variants are placeholders.
- Static analysis only. The node binary was not executed.

## Commands

```sh
N=research/work-items/RE-006-node115-orderbook-cancel-by-id-match
python3 $N/census.py --verify --rebuild
python3 -m unittest tests.test_orderbook_cancel_by_id_match_115 -v
(cd $N && sha256sum -c MANIFEST.sha256)
```
