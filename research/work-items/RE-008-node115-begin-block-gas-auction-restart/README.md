# RE-008 #3919: the step gas_auction_restart in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main with open PR #12340 (prune step). No reference
  source.
- Claim status: the slot order, the guard (clock, divide, store, flag), which
  slot words the restart reads and writes and the wrapper's arguments are
  observations from running the target's instructions. The field names
  (amount, multiplier, value, fallback) are descriptive; the use of the
  three slots as the register-token, perp-deploy and spot-pair-deploy gas
  auctions is not established here.
- Scope included: in begin_block `0x54a9c70`, the step `0x54ac215..0x54ac48d`
  (jump table `0x9269fc` over the slots, bucket guard, the call of the
  timed wrapper `0x422cff0`) and the wrapper from its entry through its work
  `0x422d025..0x422d04e`, or through its early return `0x422d38c` when the
  flag is clear; run from the function entry with every other timed phase
  skipped, on the same day, up to the fan-out `0x54aeeef`.
- Also included: the same step inlined in begin_block copy `0x54b66b0`
  (`0x54b8b72..0x54b8dbd`) and in the driver `0x2bdf8f0`
  (`0x2be1dbc..0x2be1ffd`), each run as a segment on the original layout.
- Scope excluded: the wrapper after its work (`0x422d055` on: the second
  clock read, the elapsed-time comparison against 0.01 / 0.05 s and the
  observer under the lock at `0x64e0168`; see
  [RE-001-node115-foundation-bucket-run](../RE-001-node115-foundation-bucket-run/)),
  a zero period (the divide faults), tag words other than 0, 1, 2, and
  everything else in begin_block.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-gas-auction-restart
python3 -B $P/verify.py --check          # about 10 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_gas_auction_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_gas_auction_115.tsv`; `verify.log` is
the output of `--check`.

## Method

The world of [RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/)
(subclassed), with the stored day equal to today, all four step buckets at
period `2^62`, and the three 0x40-byte slots at `+0x4570`, `+0x45b0`,
`+0x45f0` (copy layout; original `+0x3a00`, `+0x3a40`, `+0x3a80`) filled per
case, every byte not set by the case `0x5a`. The argument time (context
word 1, a 12-byte date/seconds/nanos record) is set per case; the exchange
time `+0x60` stays 2024-01-01 00:00:25.

At the wrapper's entry the script checks its record (name
`gas_auction_restart` at `0x7bac52`, the limits 0.01 and 0.05 at
`0x453530`, the flag byte `+0x20`) and that the closure holds
`(slot+0x28, slot, slot+0x20, slot+0x38)`, and logs `slot:flag`. At
`0x422d055` (`mov edi, 1`, after the work) it leaves the wrapper as its
epilogue `0x422d38c` does (`eax = r14d`, the flag; `add rsp, 0x98`, six
pops, `ret`). After the run it
checks that an absent slot is byte-for-byte unchanged and that a present
slot changed only in the words `+0`, `+8`, `+0x18`, `+0x28` (`+0x30` keeps
its fill).

40 cases: the guard fired, equal, above, never, `u64::MAX` last, period 1,
`u64::MAX` and `2^32`; the 32-bit divide (1970-01-02, period below and at
`2^32`, equal to the milliseconds); 1969-12-31 23:59:59.999999999 and
1970-01-01 00:00:00; nanoseconds 999,999,999, 1,000,000 and a leap second
(59 s, 1,500,000,000 ns); a present amount, no amount, a zero multiplier, a
zero amount, products at `u64::MAX`, just above it and far above it, a
fallback of `u64::MAX`; a clear flag with each kind of slot; no slot, one
slot, mixed slots and periods.

## Observations

1. Clock: the argument time, context word 1 (`0x54ac25e`), not the
   exchange time `+0x60`; converted to Unix milliseconds (nanoseconds / 10^6
   added, so a leap second's 1,500,000,000 ns adds 1,500 ms) and floored at 0
   (`cmovle` at `0x54ac350`). Every case agrees with an independent
   calendar computation in the script.
2. Order: the jump table visits `+0x45b0`, `+0x4570`, `+0x45f0`, i.e. the
   original `+0x3a40`, `+0x3a00`, `+0x3a80` (indices 1, 0, 2), and exits to
   `0x54ac48d`. A slot whose dword `+0` is 2 is skipped without any call.
3. Guard: q = ms / `+0x10` (a 32-bit `div esi` when both fit,
   `0x54ac3be`, else `div rsi`); `+0x18` is replaced only when q is above it;
   the wrapper's flag byte is `q > old` (`seta` at `0x54ac420`). The wrapper
   is called for every present slot, also with a clear flag, and then returns
   at once (`0x422d00a` to `0x422d38c`) without reading the clock.
4. Restart (`0x422d025..0x422d04e`): if dword `+0` is 1, `+8 * +0x20` is
   stored at `+0x28` unless the multiplication overflows (`jno 0x422d03b`;
   on overflow `+0x28` keeps its value); otherwise `+0x38` is stored at
   `+0x28`. Then the qword `+0` is set to 0, in both cases; `+8` is not
   cleared. This matches the work column of the bucket-run packet's table
   for the caller `0x4230891`.
5. The other two hosts inline the same step on the original layout (context
   at `[rsp+0x2e8]` in `0x54b66b0`, `[rsp+0x2f8]` in `0x2bdf8f0`) and call
   the same wrapper `0x422cff0`; each gives the line of `0x54a9c70` on all
   40 cases.
6. In all three hosts the step directly follows the prune step, and is
   followed by the test of the option at `+0x38e0` (original layout) and the
   collect `0x3d72dd0`; in `0x54a9c70` the votes bucket `+0x4078`
   (`+0x4be8` here) is first read at `0x54b0570`, after the fan-out.

## Results

40 cases, 96 wrapper calls, 61 with the flag set; all reach the fan-out.
17 functions of the target executed. 40 of 40 segment runs of each other
host give the same line. Vectors sha256 `b48c0e2a...ad1548a6` (full value in
`verify.log`).

Rust: `exchange::begin_block::{GasAuction, restart_gas_auctions}` (new,
`src/exchange/src/begin_block.rs`) reproduce the wrapper calls and the slots
after on all 40 lines (`src/exchange/tests/begin_block_gas_auction_115.rs`);
the same test runs the existing `Maintenance::advance` on the slots'
buckets and requires its `GasAuctionRestart` calls to equal the target's.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `jbe 0x54ac3f4` inverted (64-bit divide store) | `guard-fire` | differs |
| `ja 0x54ac3c7` inverted (32-bit divide store) | `guard32-fire` | differs |
| `je 0x54ac3d3` inverted (absent tag) | `only-first` | differs |
| `jne 0x422d02d` inverted (amount present) | `mixed` | differs |
| `jno 0x422d03b` inverted (product fits) | `restart-some` | differs |
| unchanged | `mixed` | same |
| `0x54b66b0`: `jbe 0x54b8d24`, `ja 0x54b8cf7`, `je 0x54b8d03` inverted | `guard-fire`, `guard32-fire`, `only-first` | differs |
| `0x54b66b0`: unchanged | `mixed` | same |
| `0x2bdf8f0`: `jbe 0x2be1f64`, `ja 0x2be1f37`, `je 0x2be1f43` inverted | `guard-fire`, `guard32-fire`, `only-first` | differs |
| `0x2bdf8f0`: unchanged | `mixed` | same |

No byte window, identity or gate change is claimed.

## Next question

Run the next segment of `0x54a9c70`, `0x54ac48d..0x54ac7f8`: the option at
`+0x4450` (original `+0x38e0`), the collect `0x3d72dd0` (an `l1/spot_meta.rs`
Location) over its 0x50-byte rows, and the per-item recorder calls
`0x51ca4e0` on `+0xf58`.
