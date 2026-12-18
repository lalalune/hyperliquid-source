# RE-010 #3915 #3919: node #115 spot placement run whole and compared with `place_spot_limit`

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Runs the spot placement wrapper `0x58fe4d0` (engine `0x5905cf0`) and its copy
`0x58fabd0` (engine `0x590da50`) whole in `tools/x86_115.py`. It changes no
acceptance gate.

## Method

`spot_replay.py` reuses the world of
[RE-006-node115-whole-match-call](../RE-006-node115-whole-match-call/) (every
function body is executed; allocation, copies and the log call are the only
models) and adds the spot fields that the
[book entry](../RE-010-node115-exchange-spot-book-entry/) fixture located,
now as persistent state the target updates between calls:

| Exchange field | Contents in the world |
|---|---|
| `+0x90` | pairs: one row (base token 1, quote token 0) |
| `+0xa8` | token metadata, 0x158-byte rows: token 0 "USDC" (8, 8), token 1 (2, 8) at `+0x48` |
| `+0x378` | quote halt map: token 0 present, not halted |
| `+0x3f0` | spot users: index map of 0x70-byte rows, user at `+0x58`, balances at `+0` |

Observed while building it: the spot clearinghouse passed to `0x3c11a70`
and `0x3bf4b00` is exchange `+0x80`. `0x3bf4b00` finds the user through the
index map at clearinghouse `+0x378` (hash `0x4717440`, seeds at `+0x3a8`),
then the token through `0x3ccabb0`/`0x3f16820`. A user's balances are a ring
(capacity, pointer, head, length) of 32-byte rows (token, total, hold,
fourth word), or a tree when the first word is `1<<63` (not reached here).
The fourth word stayed 0 in every run; `SpotBalance::entry_ntl` is the
Rust name for it and is also 0 here. Open-order counts are the shared map at
exchange `+0x968` that perpetual orders use.

Each operation prints: the reply (`ok` with ID and resting byte, `reason`
with the market reason and for 6 the two price words, `minimum` with the
quote name and limit bits); each fill of the reply vector (0x288-byte rows:
per side at `+0x128*k` owner `+0x100`, ID `+0xf8`, client ID `+0x114`,
earlier base and quote totals `+8`/`+0x10`; price `+0x250`, lots `+0x260`,
notional `+0x268`, time `+0x278`, taker side `+0x284`); next ID, last trade
price and book total; every level with its FIFO and client-ID entries (the
decoder of the perpetual replay, with all its invariant checks); open-order
counts; every spot balance (token, total, hold, fourth word).

`src/exchange/tests/spot_call_115.rs` runs `Exchange::place_spot_limit`
(`execute_spot_limit` and `finish_spot_placement`) with the same inputs and
prints the same lines from public state.

## Result

35 sequences (15 directed, 20 random with seed `0x5905cf0`), 168 operations,
1,980 lines (`src/exchange/tests/data/spot_call_115.tsv`, sha256 in
`spot_replay.log`), 1,182,138 interpreted instructions in 174 functions.
Replies: 129 accepted, 24 reason 8 (IOC without a fill), 8 minimum notional,
4 reason 6 (ALO cross), 2 reason 18 (balance too small for the hold). 39
fills, 240 level lines, 932 balance lines. Directed sequences: resting on
both sides, maker partial and full fills, taker remainder rests, a sweep over
two levels with price improvement, time priority, IOC, ALO, minimum
notional, self-trade, short quote and short base balances, client IDs, a
clock change.

**All 168 operations print the same lines in Rust and in the target.** No
Rust change was needed.

The copy `0x58fabd0`/`0x590da50`, with exchange fields from `0x7c0` moved
by `+0xb70` and the skipped bytes poisoned, prints the same 1,980 lines
(35 of 35 sequences); `0x5905cf0` is not executed in that run. Control: the
copy on the unshifted world stops (read of address 0).

## Controls

* Mutation sweep (`records.json`): every conditional jump that the sequences
  execute in `0x58fe4d0` (20) and `0x5905cf0` (94) was inverted alone and all
  sequences rerun. Wrapper: 5 change lines, 3 stop, 12 unchanged. Engine:
  39 change lines, 34 stop, 21 unchanged. Unchanged jumps are listed; they
  are unobserved by these sequences, not shown equivalent.
* `edited_spot_vectors_are_detected` edits eight committed lines (fill lots,
  an earlier total, taker side, a balance, a FIFO size, an open-order count,
  a client entry, a reply reason) and requires exactly that operation to fail.
* `tests/test_spot_whole_call_115.py` reruns three sequences against the
  committed lines and checks that inverting `0x59060d0` (the branch on the
  result of the quote and halt lookup `0x3c11a70`) is seen.

## Limits

* No fees were charged in any fill on either side: totals move by exactly
  price times lots. Fee rates, fee tiers, builders and the fee pool are not
  exercised; nor are the outcome and paired books, quote halts, tree-form
  balance maps, more than one pair, or the events vector (`0x58fe4d0`'s
  seventh argument), which is not compared.
* Reason 18 appears only for a short taker hold; a short maker total
  (`0x3c0c8b0`) is not reached.
* The comparison is behavioural. It is not evidence of byte equivalence.

## Reproduce

```sh
P=research/work-items/RE-010-node115-spot-whole-call
python3 -B $P/spot_replay.py --check --copy --sweep   # about 4 min; writes records.json
python3 -m unittest tests.test_spot_whole_call_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_call_115
(cd $P && shasum -a 256 -c MANIFEST.sha256)
```
