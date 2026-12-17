# RE-008: #115 vote path `0x2e07a00`: pacing gate, drift and earliest vote time, emulated

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `13d77f4c8`.
- Claim status: observations from interpreting the target bytes with stubbed callees. Helper
  names (chrono `signed_duration_since`, time addition) and the packed date encoding are
  inferences that the executed helpers and the `.rodata` table support.
- Scope: `0x2e07a00..0x2e08745` (3,397 B, FDE-exact) from entry, with the drift helper
  `0x1567ba0` and `0x162a290`, the time addition `0x1570f30` with `0x15ed960`, `0x162a9a0` and
  `0x16290d0`, the vote data builder `0x59608b0`, the block clone `0x2e32e60`, the ancestor
  walk `0x2e20b00`, the signed vote wrapper `0x2786530` and the queue push `0x2e223f0`
  executed. Recording stubs stand in for hashing (`0x57e8d40`), signing (`0x1588750`), the
  stake set lookup (`0x595e5c0`), membership (`0x4d3e310`), proposer selection
  (`0x595cb30`), the lazy read `0x1560a40`, drops, `free` and `memcpy`. Blocks carry no
  transactions and a zero parent hash, so the batch loops, parent lookups and requests are
  not exercised (other packets cover them).

## Reproduce

Python 3.12.3, Capstone 5.0.7 (decoder in `tools/x86_115.py`).

```sh
p=research/work-items/RE-008-node115-vote-time-emulation
python3 $p/verify.py            # re-derives facts.tsv, vote.tsv, controls.tsv; fails on drift
python3 $p/verify.py --print    # the vote table only
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the three TSV files. The binary is only read. The shared
decoder stops at `shld r/m64, r64, cl` in `0x15ed960` and `movmskps r32, xmm` (`0f 50 c1`) in
`0x2e20b00`, and the shared machine refuses the 32-bit `cvtsi2sd` (`f2 0f 2a c6`) at
`0x1567bcd`. `verify.py` handles exactly these three sites locally and lists them in
`facts.tsv`; `tools/x86_115.py` is unchanged (RE-003 pins its digest).

## Evidence

The state starts from the constructor values of `0x2e1b6b0`
(`RE-008-node115-certified-fifo-emulation`): earliest vote time `+0xb90` and clock `+0xb9c`
at 1970-01-01 00:00:00 (`0xf6401a:0:0`). V01, V02, V15 and V16 keep both; the other vectors
move the clock (default 2026-12-16 00:01:40), and V03..V10 also the earliest vote time. The last voted round
`+0xae8`, current round `+0xae0`, committed round `+0x380`, zero-hash round `+0x388` and the
pacing byte `+0xbd4` are inputs. The block is a ring element of `+0x2c0` (key, then a
0x178-byte block: QC tag `0x8000000000000001` at `+0x18`, QC at `+0x20` with round `+0x50`,
`f38` `+0x58`, `f40` `+0x60` and parent hash `+0x68`, time at `+0x110`). Every changed byte
of a 0x1000-byte state window must be `+0xae8`, `+0xb90` or the queue length `+0x3d0`.

1. Pacing gate `0x2e07a14..0x2e07a4b`: the vote stops, with no call and no write, when the
   clock is earlier than the earliest vote time, compared as (date `setl` signed, second
   `setb` unsigned, nanosecond `jae` unsigned). Equal times pass (V01, V06). A later field
   rejects (V03..V05, V09 inside leap seconds). A negative date (year -1) is earlier than
   1970 (V08; C01 makes it unsigned and fails V08); an out-of-range second `0x80000000`
   compares unsigned (V10; C02).
2. `+0xae0 <= +0xae8` (V11, V12) or `<= +0x380` (V13) stops the vote. A block whose QC round
   plus one is not the current round is not a candidate (V14).
3. With a zero parent hash the block time must exceed 1970-01-01 00:00:00 (`0xf6401a`,
   `0x2e07e86..0x2e07f31`): equal is rejected after the block hash (V15), one nanosecond later
   passes (V16). `0x2e20b00` then needs `+0x388 == +0x380` (V17 drops the set and stops).
4. A stake lookup error (V18) is released and stops the vote; non-membership (V19) and the
   timeout byte `+0x8d0` (V20) stop it too. All three call the lazy read `0x1560a40`
   (`0x2e08569`), which the drift exit skips.
5. Drift: `0x1567ba0` returns `|0x162a290(block time, clock)|` as f64 seconds (`secs +
   nanos / 1e9`, `.rodata 0x458d50`, abs mask `0x450180`, non-finite gives 0.0), and
   `ucomisd 0x459518 (3.5); ja` rejects. Exactly 3.5 s passes in both directions, across
   midnight and across a year end (V21, V23, V25, V27); 3.500000001 s is rejected (V22, V24,
   V26, V28), as is one day in the past (V29, 86400.0). `0x162a290` follows chrono: days from
   the 400-year cycle and the leap-day table at `0x46bcaa` (401 bytes, equal to
   `(y+3)/4-(y+99)/100+(y+399)/400`), then seconds of the day, plus one second when the block
   has the later second and the clock is inside a leap second. A clock at `59 s + 1.5e9 ns`
   is therefore 3.5 s before `63 s` (V30, passes) and 3.500000001 s before `63 s + 1 ns`
   (V31, rejected); without that rule (C11) both would be 1 s smaller. Across midnight from
   `86399 s + 1.5e9 ns` the rule does not apply (V32 2.5 s, V33 rejected).
6. Vote: the vote data from `0x59608b0` carries the block round (QC round plus one,
   saturating), the QC round and the set round (`f38` when `f38 + 1 == f30`, else `f40`; V39,
   V40). The stake lookup and the proposer query receive the set round; the proposer round
   is the QC round plus two, saturating (V40: `u64::MAX`). On a proposer error (V41) the error
   is released and nothing is written. Otherwise `+0xae8` becomes the block round
   (`0x2e08523`) and `+0xb90` becomes the clock plus the f64 at `0x459038` (0.05) when
   `+0xbd4` is set, or plus 0.0 (`0x2e08546..0x2e08672`, helper `0x1570f30`). The results
   equal the arithmetic of `0x2e19920`: `00:01:40.05` (V06), unchanged without pacing (V34),
   the next day `00:00:00.04` (V35), staying in a leap second `59 s + 1.55e9` (V36), leaving
   it to `60 s + 0.01e9` (V37) and `NaiveDateTime::MAX` past `+262142-12-31` (V38). The vote
   message (tag `0x8000000000000001`, `0x178` bytes) is pushed to the queue at `+0x3c0`.

`controls.tsv`: eleven single-instruction mutations each change 1 to 29 vector outcomes:
signed and unsigned comparisons of the pacing gate, the equal-time pass, the last voted
bound, the genesis time bound, the inclusive 3.5 s bound, the pacing byte sense, the timeout
byte, the next leader offset, the non-finite branch of `0x1567ba0` and the leap-second rule
of `0x162a290`.

## Implementation and comparison

Not yet compared in this commit. `HotStuffVoteState::try_vote` in `voting.rs` still reads
`now_nanos` and its own `min_vote_time_nanos`, `last_voted_round` and `vote_pacing_enabled`,
while `0x2e07a00` reads and writes `+0xb90`, `+0xb9c`, `+0xae8` and `+0xbd4`, the fields
`RoundState` already models for `0x2e19920`. The follow-up joins them and replays
`vote.tsv` in Rust.

## Results and limitations

- 42/42 vectors run to a classified exit; 11/11 target mutations are detected.
- Stubs stand in for hashing, signing, the stake set, membership and proposer selection, so
  their own semantics are not checked here. Batches, parent lookups (`0x24c5ba0`), requests
  (`0x2e20050`) and the tree form of the pending map are not exercised. Block times inside a
  leap second are not used. No compiled comparison, byte-window registration or progress gate
  is claimed.

Next question: join the earliest vote time, clock, pacing byte and last voted round of
`try_vote` with `RoundState` and replay `vote.tsv` against it.
