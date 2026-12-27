# RE-010 #3919 node #115: the post-only period while HLP does not cancel

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Findings marked "read" come from the
disassembly only.

## Question

`begin_block` (`0x54a9c70`) sets `post_only_until_time` (state +0x4e04) and `post_only_until_height` (+0x4d98). When, to
what, and what does the node refuse until then?

## Who sets the words

1. The time at +0x4df8 is `last_hlp_cancel_time` (the order of the state fields in `RE-008-abci-state-fields-115`).
   `cancel` (`0x55687e0`) and `cancelByCloid` (`0x556f2c0`) set it to the clock (+0x60) if the account is one of the 16
   addresses of `0x421a520` and `0x421a3c0`. They do so before they look at an order, so also if no order is found, but
   not for a list of more than 10,000 rows (tag 0x158). Nothing else writes it apart from the decoders of the state.
2. `0x54ae08f..0x54ae383` in `begin_block` has two conditions, in this order: the chain byte (+0x170a) is at least 2
   (Local 0, Sandbox 1, Testnet 2, Mainnet 3), and the clock is later than `last_hlp_cancel_time` plus 30 seconds. Then
   the time becomes the clock plus 120 seconds, and the height becomes the height (+0x28) plus 200, at most 2^64 - 1. A
   time that cannot be represented becomes the last one there is.
3. It does not look at the old words. Each run of the begin step in a pause moves the end, so trading opens 120 seconds and
   200 blocks after the last of them. The step runs only in the first block of a period of `begin_block_logic_guard`
   ([RE-012-i11358-state-file-clocks](../RE-012-i11358-state-file-clocks/README.md)). A cancel does not end the period, it
   only stops it from moving.
4. Place (read): after the step with number 7 of the step timer and before the new day (`0x54ae38a`), the TWAP slices
   and the repetition of an old price update. The caller has moved clock and height before (`0x5483fb2..0x5483fe5`).

The earlier reading in `RE-010-i3919-set-global` (a chain of at least 2, more than 30 seconds, 120 seconds, 200 blocks)
was right. "The first block after a pause" was not: it is every run of the begin step during it.

## Who asks

`0x55ff970` gives 2 if clock and height have reached the two words, else 1 if the height is at least the first height of
the hardfork (+0x10) plus 5,000, else 0. The other readers have the same comparison inline. `verify.py` finds them by the
displacements in `.text` and runs the comparisons on the same 240 states.

| Reader | Used by | Not reached |
| --- | --- | --- |
| `0x55ff970` from `0x517beb5` | perpetual orders, modifications | 0x78 with the code, unless a limit order with ALO |
| `0x55ff970` from `0x517c70d` | spot orders, modifications | the same |
| `0x55ff970` from `0x57cae80`, `0x57cb44b` | TWAP orders, spot and perpetual | 0x78 with the code |
| `0x5a224d2` in `0x5a21ed0` | a triggered or trailing order | 0x78 with the code |
| `0x5597aa3` in `0x5597a60` | `withdraw3`, after the length of the texts | 0x79 with the code |
| `0x54aed34` in `begin_block` | TWAP slices: a byte for `0x5a15bb0` (effect not read) | the byte is 1 |
| `0x54b0cdf` in `begin_block` | repetition of an old price update | code 0: not repeated; code 1: repeated |
| `0x2b7c792` in `0x2b7c760` | the `exchangeStatus` reply, the time only | the special status |

Each function has two more copies on layouts whose fields are 0xb70 lower. `verify.py` checks that they touch the same
fields. `0x2b7c760` has no copy.

The age of a price update and the period of its guard come from the block time that the caller gives (`0x54ac25e`,
`0x54b0caa`), not from the clock, which never goes back.

## Rust

- `exchange::post_only::post_only_until`: the step of `begin_block`.
- `hl-node` keeps `last_hlp_cancel_time` in a section at the end of the ledgers, sets the two words when a block begins,
  and gives them to orders, modifications and `withdraw3` (`src/hl-node/src/global_prices.rs`, `block_actions.rs`). The
  decisions on orders were in `exchange` already (`OrderContext`), as were those of `withdraw3` in `action-dispatch`.
- `src/hl-node/src/block_actions/tests/post_only.rs` runs blocks on the vectors
  `src/exchange/tests/data/post_only_period_115.tsv` and stores and loads the state after each block.

## Controls

`verify.py` changes one byte of the target at a time, `mutants.py` one place of the Rust sources. All are detected
(`offline.log`).

## Limits

- The value of `last_hlp_cancel_time` in the first state of a chain is not known. Until `hl-node` has run a cancel of an
  HLP address, it sets no period. #115 would be post-only if that value is older than 30 seconds.
- A start from a state file reads, keeps and writes the three fields
  ([RE-012-i11358-state-file-clocks](../RE-012-i11358-state-file-clocks/README.md)). Blocks cannot hold orders or
  withdrawals then, so nothing asks for the period.
- `hl-node` drops the code of tags 0x78 and 0x79 in its replies.
- Not connected in `hl-node`, which does not run them in blocks: TWAP orders and slices, triggered orders, spot orders.
  `exchange::spot_orders` and `exchange::perp_trailing` have the condition.
- The slices of the order functions start after their earlier checks. That these come first is known from the packets
  of the order functions.
- Block times are compared in nanoseconds here, but the age of a price update in whole milliseconds.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-post-only-period/verify.py
python3 -B research/work-items/RE-010-i3919-post-only-period/mutants.py
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib post_only
```
