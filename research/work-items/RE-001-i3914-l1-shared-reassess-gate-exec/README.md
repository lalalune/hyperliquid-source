# RE-001 #3914: the clock gate of reassess driver 0x2bed270 executed on #115 bytes, with a Rust model

- Component ID: l1-shared (issue #3914). Follows `RE-001-i3914-l1-shared-sweep-caller-exec`, whose next question was
  what `0x2bed270` (called from begin_block with the address of stack `+0x480`) decides from the two clocks
  (`0x2bed3b6..0x2bed418`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is never executed.
- Source commit: origin/main `5098d68204` plus this lane's open commit `105386b988` (pending-pass time binding).
- Claim status: observation for the executed decisions, the five call sites and the constant; reading byte `+0xb9a`
  as the chain (2 = testnet, 3 = mainnet) comes from `RE-010-i11358-vault-address` and
  `RE-010-node115-empty-key-handlers` and is inference here. No gate change, no window registered.
- Scope included: every instruction from the entry of `0x2bed270` to the gate's two exits on the path where
  exchange dword `+0x80` is not 1 (`0x2bed281` -> `0x2bed333` -> `0x2bed398`), i.e. the 37 instructions
  `0x2bed3a8..0x2bed435`; the same for the layout-B twin `0x54c7b10` (34 instructions `0x54c7c4c..0x54c7cce`).
  Excluded: the native-token lookup taken when `+0x80` is 1 (it calls `0x45547e0`; the earlier packet read RSI's
  survival there manually), everything after the gate (`0x22f06c0` onward: the fee selection, batches and
  credit, which `RE-004-i3913-daily-ledger-settlement` covers for `0x54c7b10`/`0x54c6f10`), and unwinding.

## Reproduce

Python 3.12 with capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec/verify.py   # compare with offline.log
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test reassess_gate_115)
bash research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec && sha256sum -c MANIFEST.sha256)
```

`verify.py` reads the ELF only (about 2 s). It checks both FDEs, the gate equivalence, the five call sites and the
constant `0x5ff7b8`, runs both gates on 600 cases through `tools/x86_115.py`, compares each decision with an
independent Python model, refutes seven alternative readings, runs nine target mutations and checks that
`records.json` and `src/node115-agent-erase-state/tests/reassess_gate_vectors.tsv` have not drifted (`--write`
regenerates them).

## Evidence

Each case writes the exchange time (packed chrono date at `+0x60`, seconds of the day at `+0x64`, nanoseconds at
`+0x68`), the chain byte `+0xb9a` and the previous time (same 12-byte layout) behind RSI, and runs from the entry
until `0x2bed435` (run) or `0x2bedbe1` (the epilogue: skip). Layout B runs `0x54c7b10` to `0x54c7cce` / `0x54c85e8`.
On every run path EBP holds the exchange date, which the next instruction stores for `0x22f06c0`.

Observed rule (both layouts, all 600 cases):

- chain byte 2: `secs*0x91a2b3c5>>43` is the hour, `secs*0x88888889>>37` the minute count and
  `(that*0x8888889>>33)*60` its hours again; `hour*60 + minute` of each clock is compared (`0x2bed418`). Equal
  minutes of the day return; different ones run. A whole number of days apart therefore returns, and an earlier
  current minute still runs. Nanoseconds are not read.
- any other byte: `cmp [rsi], ebp; jge` (`0x2bed42d`) on the packed dates, signed. It runs only when the previous
  date is earlier; the time of day is not read.

The two gates are the same instruction sequence: after removing A's three reloads of the exchange pointer from
`[rsp+8]`, the 34 instructions are equal up to the base register and the targets of 4 branches.

Callers (every `e8 rel32` to `0x2bed270` that decodes on an instruction boundary of its FDE; no RELATIVE slot):

| Call | Caller FDE | Previous time in RSI |
| --- | --- | --- |
| `0x2be3b31` | begin_block slice `0x2bdf8f0` | `lea rsi, [rsp+0x480]`: exchange `+0x60` before begin_block's update |
| `0x2c11a98` | action entry 64 `0x2c116b0` | `0x5ff7b8` |
| `0x2bdc0e2` | tag dispatcher `0x2bdbaa0`, after `cmp byte [r15+0xb9a], 3; je` | `0x5ff7b8` |
| `0x28cf7ad`, `0x28d3a75` | `0x28cd7a0` | stack words `(0xf6401a, 0, 0)` stored just before |

`0x5ff7b8` holds `(0xf6401a, 0, 0)`: 1970-01-01 00:00:00. With that previous time every chain other than 2 runs for
any current date after 1970-01-01, and chain 2 runs unless the current time is in the first minute of the day
(00:00:00-00:00:59), when the action paths do nothing.

Vectors (600: 363 run, 237 skip): for chains 0-3, the same time, one second, minute edges, one minute, one hour,
one and two days at the same minute, midnight both ways, earlier current times by a minute and by a day, a leap
second (nanoseconds >= 10^9 at second 59), the epoch previous time against minute 0, its last nanosecond and
minute 1, negative years (signed comparison), chrono's minimum and maximum dates, a year edge and 29 February;
chain bytes 4 and 255; 480 seeded random cases.

Refuted readings (cases that contradict each): hour only on chain 2 (13), minutes since the epoch (58), chain 2
forward only (85), date `<=` (60), unsigned dates (40), whole timestamp on other chains (40), minute rule also on
chain 3 (78). Target mutations (cases changed): chain test 2 -> 3 (227), `*60` -> `*61` (58), hour shift 43 -> 44
(58), minute shift 37 -> 38 (59), `je` -> `jne` (226), `jge` -> `jg` (60), `jge` -> `jae` (40), current seconds read
from `+0x60` (63); an identical-bytes control changes none.

## Implementation and comparison

`src/node115-agent-erase-state/cleanup.rs` (MIT, independent) adds `reassess_due(chain, previous, now)` beside
`advance_sweep`, which takes the same `previous` time. `tests/reassess_gate_115.rs` replays all 600 decisions and
checks the epoch previous time of the action paths. `rust_mutants.sh`: 8 of 8 one-rule mutants fail the test.

`src/hl-node/src/fee_tiers.rs` `is_due` states the same rule for `0x54c7b10` on millisecond clocks
(RE-012-i11358-daily-fee-tiers); for times from 1970 on, `ms / 60_000 % 1440` and `ms / 86_400_000` equal the
minute of the day and the day used here. This packet does not change it.

## Results and limitations

- What `0x2bed270` decides from the two clocks is now executed on #115 bytes and implemented. In begin_block it
  receives the same pre-update clock as the sweep gate, so the settlement runs on the first block of a new day
  (testnet: of a new minute of the day). A block time earlier than the clock leaves `+0x60` unchanged, so both clocks are equal and the gate returns on every chain.
- Not covered: the `+0x80 == 1` lookup path before the gate, all work after the gate, the meaning of the chain
  values beyond the cited packets, and unwinding. No byte identity, window or gate change is claimed.
- Next question: what `0x22f06c0(exchange+0x80, date, 14)` returns (the 14-day window the run path starts with)
  and how `0x2bed270`'s batch loop differs from the `0x54c7b10` loop already run in RE-004-i3913.
