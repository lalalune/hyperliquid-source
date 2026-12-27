# RE-001 #11362: one owner for the 18 open functions that two or three component lists count

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Registry and lists at main `e558ef9e57` (2026-12-26). Rules: [ownership rules](../RE-001-node115-ownership-rules/rules.md).
This packet decides; it changes no list, row or gate. The list owners apply the drops.

## Question

At `e558ef9e57`, 801 functions (697,876 bytes) are on two or more of the component function lists that #11362 and the component issues
use. 783 of them already have a raw-equal window, so for them the overlap only inflates the sum of the totals. The 18 without a window
could be matched twice, or by the wrong component. Which one owner does each have?

The lists, and the column that admits a row: exchange `RE-010-i3919-exchange-owned-inventory`, orderbook `RE-006-i3915-orderbook-function-inventory`,
action-dispatch `RE-010-node115-action-dispatch-function-inventory`, evm `RE-011-i3918-evm-function-inventory-115`, abci
`RE-009-node115-abci-function-inventory`, node-runtime `RE-012-node115-node-runtime-function-inventory`, l1-shared and staking
`RE-001-node115-{l1-shared,staking}-binary-inventory` (each `inventory.tsv`).

Four raw-equal windows registered to foundation that both the exchange and orderbook lists also count were added on the way
(`0x23fdb60`, a partial comparison, and `0x2d331a0`, `0x2d33e50`, `0x2d2fa80`, `0x2d301b0`).

## Method

One analyst per group of related functions read the #115 bytes: panic Locations (through the `R_X86_64_RELATIVE` addends, since the
PIE's `.data.rel.ro` holds zeros on disk), strings, the receiver's field offsets against the serializers that name the fields, callers,
callees and copies in the other code unit. A second analyst re-derived the key observations and tried to refute each decision; its
verdict is the one recorded. Both results are in [analysis.json](analysis.json), observations kept apart from inference.

## Result

[decisions.tsv](decisions.tsv): `owner`, `confidence` (after review), `first_reading`, `verdict`, the lists that should drop the function
(`drop_from`) and, for a registered row, its new owner (`move_registered_row`).

| Owner | Functions | Bytes | Confidence | Drop from |
| --- | ---: | ---: | --- | --- |
| exchange | `0x5601e50`, `0x5605ee0` | 32,654 | probable | action-dispatch, evm |
| staking | `0x469fe90` | 1,114 | proved | action-dispatch |
| l1-shared | `0x28aeac0`, `0x28b2f10` / `0x28b02b0` | 18,379 | probable | abci / exchange |
| orderbook | 10 open functions | 31,911 | 3 proved, 7 probable | exchange |
| orderbook (registered to foundation now) | `0x23fdb60`, `0x2d331a0`, `0x2d33e50`, `0x2d2fa80`, `0x2d301b0` | 13,584 | 3 proved, 2 probable | exchange; move the row |
| undecided | `0x2ae41e0`, `0x2cde430` | 21,799 | | none yet |

Main reasons (details per function in analysis.json):

- `0x5601e50` and `0x5605ee0` are the two second-unit builds (recording and timed) of the `end_block.rs` function whose first-unit copy
  is `0x2c71250` (exchange): the same callers, the `build_small_evm_block_and_apply_l1_effects` / `build_big_…` labels before the two
  calls with the flag 0 and 1, and corresponding callees. Their `l1/src/evm/hyper_evm.rs:182:62` Location belongs to the block builder,
  which the first unit emits on its own (`0x29a6b90`). So the outer function's own line is `l1/src/exchange/end_block.rs:194:32`.
  Probable, because R5a does not yet say how a line proved to be inlined counts.
- `0x469fe90`: every caller passes the Exchange field at `+0x40a0`, which the Exchange writer `0x2c6bee0` serializes as
  `staking_link_tracker` (R4).
- The three l1-shared functions work on the signature-tracker record (map at `+0x18`, policy at `+0x38`, quorum tests `0x28a9db0` /
  `0x28a9b70`). The reviewer lowered them to probable: no first-party line or type string in their own bodies.
- The orderbook functions take a `Book` (asset at `+0x110`, user map at `+0xe8..+0x100`, sides at `+0xa8`) or a `TwapTracker` (fields
  at `+0`, `+0x18`, `+0x38`, named `running_heap`, `user_to_id_to_state`, `user_to_id_to_waiting` by the serializer `0x5a0d240`) as
  their receiver. Exchange admitted all of them on callers or callees only. Four were lowered to probable because a second state
  argument makes the receiver a reading of argument order.
- `0x2ae41e0` and `0x2cde430` hold eight `hl_node.rs` lines (node-runtime) and `abci/state.rs:102` and `:113`, the latter as
  `#[track_caller]` arguments to foundation's file reader and writer. Neither file travels, so R5a does not decide. A ruling on
  inlined `#[track_caller]` Locations would settle both. abci's own README already marks them open and not counted.

Side finding: none of the three equal-length pairs among the orderbook functions is byte-identical. `0x591b240`/`0x591c1e0` and
`0x5a11d90`/`0x5a131d0` differ in two displacement operands (`+0x1338`/`+0x1340` against `+0x7c8`/`+0x7d0`, the `+0xb70` exchange
layout), `0x5a124d0`/`0x5a12b50` only in relocation fields.

## Limits

- Probable is not proved. The decisions follow rules.md; where it is silent (inlined lines) the result says so.
- The overlap of the 783 raw-equal functions is not decided here; it changes no comparison, only the sum of the list totals.

## Check

```sh
python3 -m unittest tests.test_double_listed_owners_115
```
