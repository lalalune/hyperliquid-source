# RE-010 #3919: where node #115's spot engine writes status code 9

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #3919 and #3915. This changes no acceptance gate.

[RE-010-node115-spot-whole-call-events](../RE-010-node115-spot-whole-call-events/)
decoded the status records of the spot placement `0x58fe4d0` (engine
`0x5905cf0`). The layout with word `+8` = `1<<63` carries its own code
byte at `+0x110`, with codes 1 and 9. That packet found the code-1 site
`0x5908919` but did not locate the site that writes code 9. This packet
locates it by running the target and records the decision that selects
it.

## Method (`code9.py`)

`code9.py` reruns five spot sequences that produce code 9 (`self_trade`,
`random_8`, `random_13`, `random_15` and `random_19` from
RE-010-node115-spot-whole-call). It also runs four new sequences between
P and Q, two of the eight exempt addresses tested by `0x421a520` (the
addresses of RE-006 `replay.py`). Each sequence runs `0x58fe4d0` whole in
`tools/x86_115.py`, in the world of `events.py`. The script instruments
three things:

* the last instruction to write each byte. When a 712-byte status record
  with word `+8` = `1<<63` is copied into the event vector, it prints the
  code at `+0x110` and the instruction that wrote that byte;
* the entries to `0x58e06e0` and `0x58e1f40`, with their return address
  and `r9b`;
* the per-maker decision byte at `0x5907267`.

For the five old sequences, the event lines equal those in
`src/exchange/tests/data/spot_events_call_115.tsv`, which the script
checks.

## Observations (`code9.log`)

In all 14 code-9 records of the nine sequences:

* `+0x110` was written at `0x58e27a8` (`mov byte [rsp+0x1e0], al`). The
  record is built in `0x58e1f40`, which takes the code as its sixth
  argument (`r9d`, stored at `0x58e1f51`). It is appended at `0x58e27fa`.
* `0x58e1f40` was called from `0x58e0aec` inside `0x58e06e0` (return
  `0x58e0af1`) with `r9b` = 9: 14 calls.
* `0x58e06e0` was called from the engine at `0x5907e04` (return
  `0x5907e09`) with `r9b` = 9: 14 calls. There, `r9d` is the dword at
  `+0x20` of a 40-byte entry of a removal list in the engine frame.
* 14 per-maker decisions had value 2, one per code-9 record.

Code 1 in this layout comes from two sites. 11 records were written at
`0x58e27a8` via `0x5907d29`, the loop over the 32-byte list, with
`r9b` = 1. 6 were written at `0x5908919`, the constant 1 that the
earlier packet found.

Static reading of the same path (capstone, `da.py` of
RE-008-node115-begin-block-distribute-funding). These steps are not each
traced:

* The decision byte is frame `+0x4f0`. Its writes are 3 at `0x5906aef`
  (the default), 2 at `0x5906ba3` and 1 at `0x5906c66`.
* 2 is written when the maker's user (`+0xf8`, 20 bytes) equals the
  taker's (`0x5906b48..0x5906b62`, `je 0x5906ba3`). It is also written
  when both pass `0x421a520`: the two calls at `0x5906b8c` (taker) and
  `0x5906b99` (maker) go through the same GOT slot `0x64e5ae8`, whose
  relative relocation points to `0x421a520`.
* The jump table at `0x936f04` (`0x5907631`) sends 0 to `0x5907633`, which
  pushes a 32-byte entry with byte `+0x1c` = 2. It sends 1 to `0x59076b8`
  (40-byte entry, code `0xa`), 2 to `0x590772c` (40-byte entry, code 9
  stored at `0x5907799`) and 3 to `0x590781c`.
* The loop at `0x5907da5` walks a 40-byte list and calls `0x58e06e0` with
  each entry's code. The traced call at `0x5907e04` is in this loop. That
  it reads the same list that `0x5907799` fills is shown by control 1
  below, not by a trace of the list.

## Controls (`code9.py --controls`, on `self_trade`, `exempt_pair`, `exempt_one`, `exempt_ioc`)

1. The immediate of `0x5907799` patched from 9 to 42 changes 4 of 4
   sequences. The only difference is that every code-9 status line
   becomes code 42 (1, 1, 1 and 2 lines). So this instruction is the
   origin of the code.
2. The immediate of `0x5907725` (code 10) patched to 43 changes 0 of 4.
   Decision 1 is not reached in these sequences, so code 10 remains
   untested here.
3. Inverting `0x5906b62` (same user) changes 3 of 4. `exempt_ioc` stays
   the same: both its makers are P, the taker is Q and all are exempt, so
   decision 2 follows from the exempt test either way.
4. Inverting `0x5906ba1` (the maker's exempt test) changes the three
   exempt sequences and leaves `self_trade` unchanged: A against A gives
   decision 2 through the user test.

## Exempt sequences against Rust

The four exempt sequences (13 operations, `src/exchange/tests/data/spot_code9_115.tsv`)
are printed in the format of the events packet:

* `exempt_pair`: Q sells against P's resting bid. P's order is removed
  with code 9, then A fills Q.
* `exempt_one`: P sells to A and the order fills, because only one side
  is exempt. Then P sells against Q's bid, and Q's order is removed with
  code 9.
* `exempt_ioc`: Q's IOC crosses only P's two bids. Both are removed with
  code 9 and the reply is reason 8.
* `exempt_and_user`: P rests first and A second at the same price. Q's
  sale removes P (code 9) and fills A.

`src/exchange/tests/spot_call_115.rs` now knows P and Q. Its new test
`exempt_pairs_remove_the_maker_with_code_9` runs `Exchange::place_spot_limit`
on these lines, and changing a code-9 line to code 1 makes one operation
fail. All 7 tests of the file pass (`rust.log`); no change to the Rust
library was needed: `node115-orderbook` already removes the maker when
the users are equal or both are exempt.

## What this proves, and what it does not

For these runs, it shows two things. Status code 9 in the `1<<63` layout
is the constant at `0x5907799`, passed through `0x58e06e0` and `0x58e1f40`
to `0x58e27a8`. It is chosen by per-maker decision 2, which the traced
runs reach when maker and taker are the same user or both exempt.

It does not cover the following:

* the perp engine's equivalent, which RE-006 traced through the
  per-maker step `0x5911dd0` and `0x5911eda`;
* decisions 1 (code `0xa`) and 0 (`+0x1c` = 2, later code 5 at
  `0x5907d06`);
* the other callers of `0x58e06e0` (`0x58ed6dd` with code 2, `0x58f6d3e`
  with code `0xb`) and of `0x58e1f40` (`0x58f431d`).

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-spot-code9-writer/code9.py --check
python3 -B research/work-items/RE-010-node115-spot-code9-writer/code9.py --controls
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_call_115
python3 -m unittest tests.test_spot_code9_writer_115
```
