# RE-008 #3919: first perp dex lookup and the spot period gate in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12340. No reference source.
- Claim status: the gate's rule, the spot call's arguments, the unwrap
  blocks and the discarded date arithmetic are observations from running the
  target's instructions. "Spot period step" is a descriptive name for the
  call `0x3bf6950`, whose own work is not run. That byte 2 is Testnet comes
  from `node115-chain-name-codec` (`Local 0, Sandbox 1, Testnet 2,
  Mainnet 3`) and the RE-010 validator-vote packet, which places the chain
  byte at original `+0xb9a` / copy `+0x170a`. The inference that the source
  calls the helper at `l1/src/dex_registry/clearinghouses.rs:11` comes from
  the unwrap Location; the helper's name is not known.
- Scope included: in begin_block `0x54a9c70`, `0x54ac702..0x54ac7f8` (the
  first dex test, the Err drop `0x44e0810`, the 30 s addition through
  `0x15ed960` / `0x162a9a0` and add-days `0x16290d0`), and the gate
  `0x54acdf4..0x54acee6` up to the call through slot `0x64e78c8`
  (`0x3bf6950`) or the skip target `0x54ae021`. Run from the entry with
  every timed phase skipped, on the same day (the new-day step does
  nothing). The same code in begin_block copy `0x54b66b0` (dex part
  `0x54b8e7a..0x54b8f70`, gate `0x54b96cb..`, call `0x54b97c3`, skip
  `0x54ba936`) and the driver `0x2bdf8f0` (dex part `0x2be20ba..0x2be215f`,
  gate `0x2be28e6..`, call `0x2be29de`, skip `0x2be3b26`), run as segments.
- Scope excluded: `0x3bf6950` and everything after the call (the result's
  iteration `0x51e06d0` and the per-item work at `0x54acf10..0x54ae021`);
  everything from `0x54ae021` to the fan-out `0x54aeeef`; chrono's own
  functions (run for real, not modelled beyond the vectors); chain bytes
  other than 0, 1, 2, 3, 4 and 255.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-period-gate
python3 -B $P/verify.py --check          # about 40 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_spot_period_gate_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_period_gate_115.tsv`; `verify.log`
is the output of `--check`.

## Method

The world of the gas-auction packet (the new-day world: one perp dex,
exchange time at `+0x60`, `+0x6c` equal to today's date, every step bucket
at `2^62`, the gas-auction slots absent, the phase tracker `None`), plus per
case: the chain byte at `+0x170a`, the 12-byte time behind context word 2
(previous), the exchange time at `+0x60` (now), the first dex's time at
`+0x4fc` and, for two cases, a dex count of 0. The call `0x3bf6950` is
stopped at its entry after checking `rsi = exchange + 0x80` and
`r8 = exchange + 0x4648`, and logged as `chain:now` read through `rdx`.
add_days calls whose return address is the instruction after the dex part
are logged as `date:days>result`.

The segments of the other two hosts get the original layout (`+0xb9a`,
`+0x3ad8`, dexes at `+0x7c8` / count `+0x7d0`), the frame slots the copies
read (`[rsp+0x18]` state, `[rsp+0x118]` &now, `[rsp+0x2e8]` or
`[rsp+0x2f8]` context, `[rsp+0x388]` &chain), and must print the same line
as `0x54a9c70` on every case.

75 cases: chain bytes 0, 1, 2, 3, 4, 255 on equal times, previous day, next
day, the same minute, the next minute, the hour boundary, midnight, a
backward minute, and previous day at another minute; for chains 0 and 2
nanoseconds, a leap second, a negative packed date, seconds words 86400 and
90000, and a year back at the same minute; two cases with no dex; and dex
times at 86369.999999999 s, 86370 s, a leap second, yesterday, the largest
date (with and without the carry) and a due step.

## Observations

1. Dex lookup (`0x54ac702`): `cmp qword [+0x1340], 0; je 0x54b5950`. The
   block stores the u16 `0x156` at `[rsp+0x60]` and calls `unwrap_failed`
   (slot `0x64df6a0`) with the 43-byte text "called `Result::unwrap()` on
   an `Err` value" and Location `l1/src/dex_registry/clearinghouses.rs:11:29`.
   Otherwise the same Err is dropped (`0x44e0810`). From the entry, a
   zero count never reaches this test: `0x54ab477` makes the same test
   first, and its block `0x54b58ee` cites the same Location. The copies'
   segments, which start at this test, reach their own blocks (`0x54c1dd0`,
   `0x2bea2ba`), both storing tag `0x156`.
2. The first dex's time (`+0x4fc`, 12 bytes) plus 30 s (`0x458cd8` = 30.0
   in `0x54a9c70` and `0x54b66b0`; the driver passes the constant
   duration without the `0x15ed960` call): `0x162a9a0` adds to the time of
   day and returns the carried seconds; if they fit i32 days
   (`jb 0x54ac7f8`), `0x16290d0(date, carry / 86400)` follows. Its result is
   not used: on all 73 calls, including `7fffd6de:1>0` (the last date, the
   addition fails), the run continues to the same gate. The day carry is
   `(seconds + 30) / 86400` on every vector, the leap second
   `86399.1500000000` included.
3. Gate (`0x54acdf4`): previous = the 12 bytes behind context word 2, now =
   `+0x60`, chain = byte `+0x170a`.
   - chain == 2 (`jne 0x54ace92` not taken): `hour * 60 + minute` of each
     seconds word (`/3600`, `/60 % 60` by multiplication) is compared; equal
     goes to `0x54ae021`. Dates and nanoseconds are not read: the same
     minute a year earlier is not due; seconds words past 86399 count whole
     hours (90000 s is minute 1500).
   - any other byte: `cmp prev_date, now_date; jge 0x54ae021` (signed: the
     negative packed date `fffe0015` is before today).
   - due: `0x3bf6950(out, exchange + 0x80, &copy of now, chain byte,
     exchange + 0x4648)`, the byte passed zero-extended (4 and 255 passed
     as is).
4. The copies give the same lines on all 75 cases.

## Results

75 cases: 26 spot calls, 47 skips, 2 unwrap stops; 73 add_days calls. 75
of 75 lines equal on `0x54b66b0` and `0x2bdf8f0`. Vectors sha256
`126bb43a...e6187` (full value in `verify.log`).

Rust: `exchange::begin_block::spot_period_step_due` (new) gives the outcome
and the call on all 73 lines with a dex; the test
`src/exchange/tests/begin_block_spot_period_gate_115.rs` also recomputes the
discarded add_days call independently (day count and
`node115_date_from_ce_days`) and checks the outcome counts.

Controls in `verify.py` (each host):

| Change | Case | Result |
|---|---|---|
| `jne` on chain 2 inverted (`0x54ace1f`, `0x54b9701`, `0x2be291c`) | `c2-next-minute` | differs |
| `jne` on the minute inverted (`0x54ace8b`, `0x54b976d`, `0x2be2988`) | `c2-next-minute` | differs |
| `jge` on the date inverted (`0x54ace9c`, `0x54b977b`, `0x2be2996`) | `c0-prev-day` | differs |
| `je` on the dex count inverted (`0x54ac70a`, `0x54b8e82`, `0x2be20c2`) | `c0-equal` | differs |
| unchanged | `c2-midnight` | same |

No byte window, identity or gate change is claimed.

## Next question

Run `0x3bf6950` itself (the spot clearinghouse at `+0x80`, the chain byte
and `+0x4648`) and the loop over its result from `0x54acf10` to
`0x54ae021`, then `0x54ae021..0x54aeeef` and the fan-out with the one-worker
registry of the prune packet.
