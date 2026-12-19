# RE-008 #3919: the spot system order 0x54c9200 that begin_block's dust conversion places

- Component ID: exchange (issue #3919, `begin_block` item; the dust
  conversion of RE-008-node115-begin-block-spot-dust-order).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12761. No reference source.
- Claim status: the user lookup, the token-0 check, the descriptor bytes,
  the clock conversion, the fill sum, the error forwarding and the book
  panic are observations from running the target's instructions. The
  meanings of the descriptor fields come from other packets (cited below)
  and from the name table at 0x7cf5b0, read here.
- Scope included: the three complete FDEs `0x54c9200..0x54c9804`,
  `0x54c8bf0..0x54c91f4` and `0x2bedf20..0x2bee524` (one body,
  RE-006-node115-orderbook-spot-system-order-match), run from their
  entries, with the user lookup 0x4716cc0 (and its hasher 0x4717440 and
  table probe 0x3ee69c0), the ring search 0x45584b0 and the B-tree walk.
- Scope excluded (stubbed, arguments recorded): the insert
  (0x590da50 / 0x5905cf0 / 0x23f0a80), the settle (0x5b03040 / 0x22f09c0),
  the flush (0x593be40 / 0x593cad0 / 0x241a3c0), the drop of the insert
  result (0x5625690 / 0x2c89630), the slot 0x64e78e0 = 0x3bfc100, std
  `Once::call` 0x5c87d50, the overflow reporter 0x4524e40 and the unwrap
  panic 0x1680c10. What the insert, settle, flush and 0x3bfc100 do is not
  claimed. The begin_block code after the call (`0x54ad7b8..`) is not run.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-place
python3 -B $P/verify.py --check          # about 12 s; writes nothing
cargo +1.95.0 test --offline --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_place_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_place_115.tsv`; `verify.log`
is the output of `--check`. (`--locked` currently fails on origin/main for
`src/exchange/Cargo.lock`, which is missing node115-sponge-permutation; the
test was run without it and the lock file was not changed.)

## Method

`verify.py` uses the World of RE-006-node115-whole-match-call (relocated
image, `.data`/`.bss`, allocator and libc stubs) and calls each copy as
`f(out, exchange, pair, px, size, &origin, kind)` on an exchange with:
the clock words at `+0x60/+0x64/+0x68` (dates made with the target's
add-days 0x16290d0 from 2024-01-01); the spot users at `+0x3f0` (IndexMap:
Vec of 0x70-byte rows, user at row `+0x58`, balance map at row `+0`; zero or
one row, or a hashed table filled with the target's hasher); balance maps as
a ring (32-byte rows: token, total, ...) or a B-tree (keys `+8`, values of
24 bytes at `+0x60`, length `+0x16a`, edges `+0x170`; one leaf or a root over
two leaves); the spot books at `+0x4648` (`+0x3ad8` for the two copies).
The stack below the entry is filled with 0xa5 so that the descriptor bytes
the target writes can be told from the ones it leaves. The lazy default row
0x64fd958 is filled with what its init function 0x3d25c00 writes (run
separately: two empty rings, zeros).

All 50 cases give the same line on the three copies (the run requires it).

## Observations

1. 0x4716cc0 looks up the address `0xee` x 20 (16 bytes at 0x450f10 plus
   `0xeeeeeeee`) in the spot users at exchange `+0x3f0`; a missing user
   uses the lazy empty row 0x64fd958 (forced on every call). If that row's
   balance map has token 0 with a nonzero first value word (the total),
   the LazyLock 0x64f01c0 is forced and slot 0x64e78e0 (relocated to
   0x3bfc100) is called as `(exchange + 0x80, 0, 0)`. A zero total, a
   missing token 0, an empty map and another user do not call it (ring,
   ring with wrapped head, leaf and two-level trees, 0 to 4 users).
2. The 0xe0-byte descriptor written before the insert: `+0` = 1 and `+8` =
   size; `+0x10` = 0 and `+0x20` = 0 (empty options, payload bytes left);
   `+0x30/+0x38/+0x40` = 0, 8, 0 (empty Vec); `+0x48` = the caller's kind
   word as is; `+0x58` = 2^63; `+0x90` = price; `+0x98` = time; `+0xa0` and
   `+0xa1` = 0; `+0xb2` = 1; `+0xb8` = 0; `+0xc8` = the address `0xee` x 20;
   `+0xdc` = 1. Every other byte keeps the stack's 0xa5 (`rest=a5` on all
   cases). The insert gets `ecx` = 0 (no priority) and `r9` = exchange.
3. Meanings: `+0x48` indexes the order-kind names of 0x4497070 (jump table
   at 0x7cf5b0, 11 entries: Limit, Market, Take Profit Market, Take Profit
   Limit, Stop Market, Stop Limit, Vault Close, Spot Dust Conversion,
   Borrow Liquidation, Twap Slice, Trailing Stop Market; strings built
   inline or read at 0x7d288d, 0x7d289f, 0x7d28b0, 0x7d28c4, 0x7d28d6).
   begin_block 0x54a9c70 (0x54ad795) and its copies 0x54b66b0 (0x54ba08a)
   and 0x2bdf8f0 (0x2be3230) pass 7, "Spot Dust Conversion", with a zero
   origin byte; the other callers 0x54efca0, 0x54f1270 and 0x2c01920 pass
   0 (Limit) with a 17-byte origin `01` + 16 bytes. `+0xb2` is the side byte of RE-010-node115-exchange-perp-
   stored-description (1 = `Side::Ask`), `+0xdc` the TIF of
   RE-010-node115-exchange-spot-book-entry (1 = `Tif::Ioc`), `+0x98` the
   timestamp and `+0xc8` the user of the same packet. So the dust
   conversion is an IOC ask of the system address `SYSTEM_USER_EE`.
4. Time: `(ce days(date) - 719163) * 86400 + seconds` times 1000 plus
   nanos / 10^6, as i64, then `max(0)` (cmovg at 0x54c944d). Equal to
   `ExchangeTime::unix_millis` on 2024-01-01 (and its last ms, a leap
   second), 1970-01-01 (0 and 1 ms), 1969-12-31 (0), 1900, year 7499 and
   year -3 (0).
5. A missing book (`pair >= +0x4658`) panics with `Option::unwrap`
   (Location 0x64b6660) after the token-0 check and before the insert.
6. Insert Ok: the fills (0x288 bytes each) are settled through 0x5b03040
   `(exchange + 0x80, fills, n, &origin, 0, 0, &events)` (origin bytes
   forwarded), then `+0x268` is summed with saturation; each carrying
   addition calls 0x4524e40 once (`[M, M, M]` reports twice, `[M-5, 5]`
   never). The result is dropped, the events (as the insert left them) are
   flushed with `(&events, exchange)`, and `out = [2^63 + 0x1b, result
   +0x38, sum, 0]`. Insert Err (`result +0 = 2^63`): no settle, no drop, the
   events are flushed, `out` = the four error words as is.

## Results

50 cases: 8 clocks, 18 user/balance layouts, 8 order fields, 13 insert
results, 3 panics. Vectors sha256 in `verify.log`.

Rust: `src/exchange/src/spot_system_order.rs` (`SystemSpotOrder`,
`insert_request` into node115-orderbook's `InsertOrderRequest`,
`sweeps_token0`, `check_book`, `system_order_result`, kind names through
the existing `SpotOrderKind`). The test
`src/exchange/tests/begin_block_spot_dust_place_115.rs` rebuilds all 50
observation strings from the inputs and the model. Hand mutations that
fail it: side Bid (every order line), sweep on any token-0 row
(`ee-ring-usdc-zero`), one overflow report at most (`fills-wrap-twice`).

Controls in `verify.py` (branch in 0x54c9200 inverted, line compared):

| Jcc | Case | Result |
|---|---|---|
| `jno` ring form `0x54c929a` | `ee-tree-usdc` | differs |
| `jne` token 0 not in the ring `0x54c9325` | `ee-ring-usdc` | differs |
| `jne` total not zero `0x54c9355` | `ee-ring-usdc`, `ee-ring-usdc-zero` | differs |
| `jne` total not zero `0x54c9355` | `other-user` | same |
| `je` tree total zero `0x54c9370` | `ee-tree-usdc` | differs |
| `jg` year > 0 `0x54c93bb` | `plain` | differs |
| `jg` year > 0 `0x54c93bb` | `clock-neg` | same (0 either way) |
| `jae` book bound `0x54c952c` | `book-missing` | differs |
| `jne` insert Ok `0x54c95ac` | `err-tag` | differs |
| `jb` sum carries `0x54c962e` | `fills-wrap` | differs |

No byte window, identity or gate change is claimed.

## Next question

What begin_block does with the output at `0x54ad7b8..0x54ae021`: the
placed size check against `out[2]`, the average price in f64, 0x3bfc100,
0x4ef4a80, 0x582c1a0, 0x3bfaec0 and the "Spot Dust Conversion" ledger
event through 0x51fbf70; and what 0x3bfc100 does to the system address's
balance (body read but not run here).
