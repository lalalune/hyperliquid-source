# RE-008 #3919: node #115 begin_block 0x54a9c70 run from its entry through the two funding guards

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
A first part of `begin_block` executed for real: `guards.py` calls `0x54a9c70`
from its entry in `tools/x86_115.py` and stops when the first two timed
phases decide. It changes no acceptance gate.

## Method

The world is the engine-copy world of
[RE-006-node115-engine-copy](../RE-006-node115-engine-copy/) (exchange fields
from `0x7c0` moved by `+0xb70`, the skipped bytes poisoned). The context
argument's first word is the exchange. The only addition is the
`clock_gettime` import (slot `0x64e1248`, read by `Instant::now`
`0x5c842e0`), answered with a constant; it feeds step timers only. Every
other instruction from the entry to the stop is the target's. Each run sets
the time words at exchange `+0x60`, one phase's period and last bucket, and
a period of `2^62` for the other phase.

## Observations

* Entry: `+0x28` zero skips the first block (`0x36cab90`); `0x54a9db2..`
  converts the packed date at `+0x60` with seconds and nanoseconds to Unix
  milliseconds (negative values become 0, `0x54a9e59`).
* `distribute_funding` (name `0x929db8`, length 0x12): period `+0x4cc8`, last
  bucket `+0x4cd0`. `0x54a9e7b` divides milliseconds by the period (32-bit
  path at `0x54aa5e4`), stores the quotient at `+0x4cd0` only if greater
  (`0x54a9e8f`), and enters the phase at `0x54a9edf` on greater, else jumps
  to `0x54aa9df`. Entered, it reads the funding rows at `+0x4638`/`+0x4640`
  (0x200 bytes each) against the dexes at `+0x1338`/`+0x1340` (0x510-byte
  clearinghouses), the wide layout; the per-dex settlement is `0x44770f0`
  at `0x54aa241`.
* `update_funding_rates` (name `0x929df5`): period `+0x4cd8`, last
  `+0x4ce0`, same rule; runs at `0x54aaae8`, skipped to `0x54ab437`.
* Both offsets equal `BeginBlockPhase::bucket_offset` (`0x4158`, `0x4168`,
  from `0x2bdf8f0`) plus `0xb70`.
* A zero period divides by zero (`0x54aa5e4`); not in the vectors.

## Result

294 cases (2 phases, 3 dates, 7 times including two leap-second nanosecond
values, 4 periods, and last bucket one below, at and one above the current
bucket): 190 enter the phase, 104 skip. `Bucket::advance` with
`ExchangeTime::unix_millis` gives the same decision and stored bucket for
all 294 (`src/exchange/tests/begin_block_guards_115.rs`), with the offsets
checked as `bucket_offset() + 0xb70`.

Controls: the Rust test changes two committed rows and requires each to
fail. `tests/test_begin_block_guards_115.py` reruns every 29th row and
inverts `0x54a9ed9` (`jbe` after the guard): an advancing bucket is then
skipped while `+0x4cd0` is still written, which shows the store and the
decision are separate.

## Not done

The phases themselves are not run: the funding rows at `+0x4638` (with the
rate configuration) are not laid out, and `0x44770f0` reaches the worker
scheduler that [exchange funding](../RE-010-node115-exchange-funding/)
supplies by contract. Inside `distribute_funding`, after the dex loop (run
here with no funding rows), the path through the step timer `0x5c87d50`
executes `lock cmpxchg` at `0x54aa79d`, which `tools/x86_115.py` does not
decode; continuing past it needs that instruction or a hook.

## Reproduce

```sh
P=research/work-items/RE-008-node115-begin-block-funding-guards
python3 -B $P/guards.py --check                # about 15 s
python3 -m unittest tests.test_begin_block_guards_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_guards_115
(cd $P && shasum -a 256 -c MANIFEST.sha256)
```
