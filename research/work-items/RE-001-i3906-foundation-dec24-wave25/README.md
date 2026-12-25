# RE-001 / #3906: foundation, wave 25: the reply to one TWAP slice

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Each rebuilt function has
the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x2d301b0`, reply to one slice of a spot TWAP | 1,662 | 1,546 | first party |
| `0x2d2fa80`, reply to one slice of a perpetual TWAP | 1,836 | 1,692 | first party |

## What they do

Arguments: tracker, user, TWAP id, the reply (fills or an error), the exchange state, the event list. The meaning agrees with packet
RE-004-node115-spot-quantity-event-replay, found independently of this build.

1. They look up the running order of the user (an empty map is made when the user has none). Without the order they return.
2. Reply with fills: sizes and limits are added up over all fills. An overflow is reported (`l1/src/qtys/mod.rs` 831:1 and 833:1)
   and saturates. When the fills have different keys, or the size is not between one and the limit, both sums count as 0. The sums
   are added to the two totals of the order (offsets 0x30 and 0x38).
3. Error 200 with one of sixteen reasons (mask `0x7fc02f9`) ends the order with the text of the reason. Its other eleven reasons do not.
4. Every other error ends the order with the text of `0x25f77a0`.
5. An order that goes on is passed to `advance` (`0x2d30830`, `0x2d30eb0`).
6. An order that ends gives a TWAP event with the running record and the text, and is removed; an error of the removal is dropped.
   The perpetual version first takes the exchange `asset / 10000` and panics when there is none
   (`l1/src/dex_registry/clearinghouses.rs` 11:29).

## What the source form decides

Sizes are those of the spot function (1,662 bytes in the node). The first two changes were measured on earlier versions of the
harness that had the third one, too; these had 1,640 bytes without them.

| Change from the harness | Bytes | Observation |
| --- | ---: | --- |
| none | 1,662 | equal |
| `if let` in place of `unwrap_or_default` on the checked sums | 1,686 | normalised similarity falls from 0.98 to 0.83 |
| `match` in its place | 1,671 | the same, from 0.98 to 0.82 |
| `Some(r.to_string())` without a local `Option` that is filled | 1,640 | the frees of two landing pads are merged |
| that local for the whole `match` | 1,667 | `advance` is called in two places |
| `for` loop in place of `try_fold` | 1,662 | the two register copies before the loop change places |
| size before limit in the accumulator | 1,662 | that pair and the two copies after the loop change places |

These forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Panic and report locations are compared by file, line and column.
- 23 of 67 operands are not proven, because the harness has stand-ins for the callees: `or_default` (315 bytes here, 332 in the
  node), the formatter of the reasons, the text of other errors, the running records, the removals, the overflow report, the drops of
  the error and event types, and the vtable of the error type (its size and alignment words agree, its two functions do not).

Build devices, not claims about the node: eight codegen units, blank lines that put calls on the node's lines, `log`, `keep`,
`other.rs`, and the functions of `tracker.rs` that share map code. `place` in `tracker.rs` is there for the same reason; it does not
equal `0x2d35a80` or `0x2d36860` and is not claimed. Names of functions, fields, reasons and types are inferred. No component gate
changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
