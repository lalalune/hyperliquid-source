# RE-010-node115-outcome-registration-ledger: which tokens, pairs and balances a decided vote on new outcomes leaves

- Component ID: action-dispatch (acceptance issue #3924)
- Target release and full SHA-256: node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `83940cff7d` of this repository; no reference source used
- Claim status: observation for what the interpreted runs show; inference where marked
- Scope included: the vote apply step from entry to return, with the spot registrations, the two genesis steps, `0x2c57090` with
  zero orders and the spot send, which the packet
  [`RE-010-node115-outcome-registration`](../RE-010-node115-outcome-registration) served; the step of the begin block that ends
  the daily counts
- Scope excluded: the four callees in the table below, which are served; a deployer other than the zero address; settlement;
  templates; `0x2c57090` with orders

Question: which rows do the callees leave for the arguments of a vote, and what must hl-node keep to follow such a block?

## Reproduce

    python3 research/work-items/RE-010-node115-outcome-registration-ledger/verify.py    # about 3 minutes, 6 processes
    (cd src/hl-node && cargo test --offline --lib l1_votes)

`verify.py` needs only the Python standard library. It reads the pinned ELF and interprets its instructions with
`tools/x86_115.py`; the binary is never executed. `--write` regenerates the tables. [`offline.log`](offline.log) has the output of
these commands.

## Evidence

| | central | timed | recording |
| --- | --- | --- | --- |
| vote apply step (entry of each run) | `0x2913750` | `0x50d3f40` | `0x50d3530` |
| registers a token | `0x2c54de0` | `0x55c78a0` | `0x55c7640` |
| user genesis | `0x2c55a20` | `0x55c8fe0` | `0x55c9dd0` |
| genesis | `0x2c52480` | `0x55c2510` | `0x55c2db0` |
| registers a pair | `0x2c53850` | `0x55c4cc0` | `0x55c5530` |
| registers hyperliquidity | `0x2c57090` | `0x55cc610` | `0x55cbcc0` |
| sends spot tokens | `0x2bfd360` | `0x54e9610` | `0x54e6510` |

Served, beside the allocator and libc:

| Callee | What the harness does |
| --- | --- |
| `0x241a3c0` and its copies | logs the outcome event |
| `0x3fbb2a0`; `0x51fb310` in the recording copy | logs the ledger event of a genesis and frees what it owns |
| `0x4524e40` | logs the alert |
| `0x3c6ddd0` | lists the users with a total of the fallback token; it runs on other threads |

`cases.jsonl` has 100 states with 182 votes: the replies, the events, and the state after the last vote. The three copies give the
same bytes. A `give` step sets a balance between two votes.

One new outcome leaves, for each of its two tokens `n`:

1. A token row (`+0xa8`): name "o" + `n`, decimals 0 and 5, no deployer, fee share 100,000, the time of the state, a gas
   price of 0 in the native token (0 without one). Its id is in the map at `+0x2f8`.
2. A supply of 2^64 - 1 (`+0x590`) and a staged genesis (`+0x570`), both of which stay. The address `0x32…` + `n` has all of it,
   with an entry value of 184,467,440,737,095.
3. A pair with the quote token, the next in `+0x90`, and its book with the price 50,000,000.
4. A row for the pair in the hyperliquidity map at `+0x3fc8` without a ladder. The option at `+0x0` of the token row becomes `Some(0)`:
   `0x2c57090` with zero orders costs nothing and moves no balance, also when `0xff…ff` or the user has USDC.

The replies that these callees give on their own:

- `0xee` "duplicate token names not currently allowed" if a token has the name "o" + `n` already, unless `+0x3e8` allows it. The vote
  stays decided, and what was made before stays.
- `0x15f` from the send, if a holder of the fallback is `0x22…22`; `0x106`, if the holders have more than 2^64 - 1 together. Both stop the
  outcomes with `0x155`, and holders before that one keep what they got.

A holder of `x` of the first fallback token gets `x` of the new one, with an entry value at the price 50,000,000 (a value that does
not fit in a word is 0). The hold of the fallback balance has no effect. The per-user counters at `+0x968` stay 0. With another
quote token the price (`0x3bf61d0`) is that of the new pair times that of the first pair of the quote token with USDC, scaled by
`0x3c201e0`. If there is no such pair, or the product is too large, the price is 0 and `0x3bfa910` leaves the entry values of
both sides as they are: the holder has 0 and the system address keeps all of its own. `0x3bf61d0` also has no price for a
token of a fallback outcome; no send here has one, so this is only read from the disassembly.

The count of the day (`+0x250`): the begin block sets it to 0, right after the prune of the votes, when the day of the previous
block (`+0x6c`) is before the day of this one (`+0x60`). `days.tsv` has 26 pairs of days, run from `0x2be5ce5` to `0x2be5fea`
(timed `0x54bcc64`, recording `0x54b0615`) with the same result in the three copies; the days compare as signed words and the
second has no effect. The same step sets the count of each deployer in the map at `+0x218` to 0 (`+0x38` of the value, two rows).
What it does to the first perpetual DEX (`+0x4b8`) and to `+0x9b8` to `+0xb70` is not compared.

`mutants.tsv` has each conditional jump of `0x2c57090` and `0x38bc000` with the opposite condition: 83 jumps, 22 killed, 58 not
reached and 3 survived. Those not reached are mostly the ladder of orders. The survivors: `0x38bc196` and `0x38bc65a`
initialize defaults, and `0x38bc2d7` looks for a token among the balances of `0xff…ff`. The bytes of `0x38bc000` are matched in
[RE-001-node115-hyperliquidity-seed-38bc000](../RE-001-node115-hyperliquidity-seed-38bc000), which does not run it; here it runs
with zero orders only.

## Implementation and comparison

`src/hl-node/src/l1_votes/registration.rs` gives `State::register` of action-dispatch the ledgers of hl-node. `Outcomes` keeps
the counters and the limits (`+0x238` to `+0x288`), and the spot market has the tokens with an outcome and the free ones.
A block with such a vote is now followed instead of refused, if the snapshot has the counters, the spot market, the
registered tokens and the status of the quote tokens.

- `a_decided_vote_leaves_the_ledgers_of_the_interpreted_code` replays all states of the table with exact equality.
- `votes_make_outcomes_with_their_tokens_and_pairs` does it with signed blocks, checkpoints between them and a change of the day.

Not compared, since hl-node does not keep them: the option at `+0x0` of a token row, the empty hyperliquidity row, the tokens that a user was
credited with (`+0x610`) and the events.

This compares behaviour. No Rust function was compared with the bytes of the node.

## Results and limitations

- Interpreted runs show what these inputs do, not all inputs. The state has one perpetual DEX without markets, no vaults, no
  sub-accounts and no staking.
- hl-node lists the holders by address. Which order #115 has is not known; it matters only when a send fails.
- That a question's outcomes are at `+0x120` after a restart is derived from the questions, not read from a state file.
- The daily counts of deployers are not kept, as hl-node has no deployers.
- No progress gate is requested.

Next question: which reader of a state file has `+0x238` to `+0x290`, so that a snapshot of the node fills the counters?
