# RE-010-node115-outcome-registration: how node #115 makes the outcomes, tokens and questions of a decided vote

- Component ID: action-dispatch (acceptance issue #3924)
- Target release and full SHA-256: node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `d8f3a1aeef` of this repository; no reference source used
- Claim status: observation for what the interpreted runs show; inference where marked
- Scope included: `0x2c5d4b0`, which makes one outcome with its two tokens and their pairs, `0x2c5d0f0` and `0x2c21ec0` for
  its question, and the vote apply step around them, from entry to return
- Scope excluded: the seven callees of the exchange in the table below, which are served; a deployer other than the zero address
  (user action 88 has one); settlement; outcomes from a template

Question: what does a decided vote for new outcomes change, in which order, and what is left when a step fails?

## Reproduce

    python3 research/work-items/RE-010-node115-outcome-registration/verify.py    # about 3 minutes, 6 processes
    (cd src/action-dispatch && cargo test --offline --test l1_vote_register_115)

`verify.py` needs only the Python standard library. It reads the pinned ELF and interprets its instructions with
`tools/x86_115.py`; the binary is never executed. It uses the harness and the votes of
[`RE-010-node115-outcome-registration-checks`](../RE-010-node115-outcome-registration-checks). `--write` regenerates the tables.
[`offline.log`](offline.log) has the output of these commands.

## Evidence

| | central | timed | recording |
| --- | --- | --- | --- |
| vote apply step (entry of each run) | `0x2913750` | `0x50d3f40` | `0x50d3530` |
| makes an outcome | `0x2c5d4b0` | `0x55d8810` | `0x55d7010` |
| makes a token | `0x2c5cce0` | `0x55d6720` | `0x55d6390` |
| inserts a question | `0x2c5d0f0` | `0x55d6ab0` | `0x55d6d60` |
| adds an outcome to a question | `0x2c21ec0` | `0x5554e80` | `0x5554660` |

Served, with their arguments in `cases.jsonl` (the central copy of each):

| Callee | What it does (inference from the packets of the spot deployment) | Arguments |
| --- | --- | --- |
| `0x2c54de0` | registers a token | zero address, name "o" + index, decimals 0 and 5, gas 100,000, 0 |
| `0x2c55a20` | user genesis | zero address, token, `0x32…` + index with "18446744073709551615" |
| `0x2c52480` | genesis | token, "18446744073709551615", 1 |
| `0x2c53850` | registers a pair | zero address, token and quote token, 0.5 |
| `0x2c57090` | registers hyperliquidity | zero address, pair, "1.0", "1.0", 0, 0 |
| `0x2bfd360` | sends spot tokens | from `0x32…` + index, to, token, amount |
| `0x241a3c0` | takes the event | one row of 0x2c8 bytes with tag 7 |

One outcome (`0x2c5d4b0`):

1. `0x101` unless the quote token has status 0 at clearinghouse `+0x378` and a zero byte at `+0x10` of its row. Then `0x158`
   for a side name over 100 bytes; an empty name and two equal names pass.
2. `0x3c4af90` takes the first two tokens of the free set `+0x290`, from id `+0x258` on, that have no pair or one pair with this
   quote. With fewer than two it takes none of them and makes two tokens.
3. A made token goes into the free set before its user genesis. The second token is made also when the first failed; the
   first error is the reply. The outcomes are not stopped, and a token without its user genesis stays in the set: later votes
   then get "token is not valid".
4. "outcome token already deployed" if the token is in the map `+0xd8`; "token is not valid" unless its system address has
   2^64 - 1 of it and no hold; "outcome unexpected" if the id is taken.
5. Token to outcome (`+0xd8`), out of the free set, the outcome row (`+0x168`), next id `+0x238` and outcomes today `+0x250`.
6. For each side: a token without a pair gets one, with hyperliquidity. The price of its first pair (book `+0x108`) becomes 50,000,000.
7. The event. An error in step 6 sets the pause byte `+0x2a8`, raises the alert of `exchange/impl_outcome.rs:355` and answers
   `0x155`; what steps 3 to 6 changed stays.

A question makes its fallback ("Yes" and "No") and then each named outcome like this. Then `0x2c5d0f0` answers "invalid question"
for a taken id, and `0x193` with 8 or 9 unless the tokens of the fallback have a supply (`+0x590`) and all of it is still at the
system address. It inserts the question without named outcomes, with an event, and `0x2c21ec0` adds them one by one. After an
error the outcomes that were made stay, without a question.

`0x2c21ec0` tests the supply of both new tokens in the same way. It adds the outcome to the set of the question and to the map
`+0x120`. Each holder of the first token of the fallback then gets the same amount of the first token of the new outcome
from its system address, and the event has the whole question. A failed send stops the outcomes as in step 7. `0x3bf4430`
first adds up the amounts and saturates at 2^64 - 1. Each addition that is over it raises the alert of `qtys/mod.rs:835`
(`0x3bf47e7`), also after the first one, and nothing else changes: the holders `named_holders_over_twice` give two alerts.

An outcome of a question takes the number at `+0x70` from the fallback; all others get 0.

`cases.jsonl` has 268 states with 392 votes: replies, calls, events, alerts and the state after each vote. The three copies give
the same bytes. After each vote the live allocations are those of the state.

`mutants.tsv` has each conditional jump of 20 functions with the opposite condition: 417 jumps, 317 killed, 88 not reached by
these runs and 12 survived. The survivors:

- `0x3c08ac0`, `0x3c08ba5`, `0x3c08bab` choose between two ways to find a row of a map with one entry; `0x3bf470e` is the wrap of a ring.
- `0x2c21da5` and `0x3c0bdf6` initialize the default balances; `0x2c21dc3` is in the diagnostic after a failed send.
- `0x2706a00`, `0x2c5e0eb` drop a reply that owns nothing; `0x2c6005b`, `0x2c6006c` are ends of an iterator chain.
- `0x2c5cdd3` is the search in an empty tree node.

## Implementation and comparison

`src/action-dispatch/src/outcome/making.rs`: `State::register`, with the served callees behind the trait `Exchange`.
`src/action-dispatch/tests/l1_vote_register_115.rs` replays the table with exact equality.

This compares behaviour. No Rust function was compared with the bytes of the node.

## Results and limitations

- Interpreted runs show what these inputs do, not all inputs. The state has at most 68 tokens, and each kind of callee fails at most once.
- The callees are served: a failure has the tag `0xee` and no effect of its own. What the real ones answer for these arguments
  was not run here.
- The list of the holders is served too, since `0x3c6ddd0` runs on other threads. That it has each user but the system address with a
  total that is not zero, and that total, is read from the disassembly of `0x3914b40`.
- The second set of a question (`+0x50`) is empty in all runs.
- `State::register` leaves out tests of `0x3c07de0`, `0x3c08a60` and `0x3c09590` that a vote cannot fail after the earlier checks.
- hl-node does not use it: it does not have the limits, counters and free tokens, and still refuses such a block.
- No progress gate is requested.

Next question: which rows do the seven callees leave for these arguments, and which reader of a state file has `+0xd8` to `+0x2a8`?
