# RE-001 #3914: agent-sweep caller slice 0x2be3e9c..0x2be4149 executed on #115 bytes, checked against `advance_sweep` and the nonce floor

- Component ID: l1-shared (issue #3914, "Agent tracker" caller contract and "Agent behavior vectors": time
  boundaries). The slice belongs to the exchange begin-block function `0x2bdf8f0` (#3919); only the part that
  decides and parameterises the agent sweep is covered here. Rust models: `advance_sweep` in
  `src/node115-agent-erase-state/cleanup.rs` and the floor inside `nonce::prune_nonces` (`nonce.rs`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `1a26ae162f`.
- Claim status: observation for the executed results (branch taken, counter handed to `0x2a8ccc0`, stored counter,
  RDX/RCX/RSI/RDI at the sweep call). Static bindings: stack `+0x480` is begin_block's copy of the exchange
  clock taken before the update; stack `+0x1c0` is begin_block's new-time argument (section below). No gate change, no window registered.
- Scope included: every instruction of `0x2be3e9c..0x2be4149` (145 instructions, all visited), run from the
  tracker/owner-map address setup to the stop before the sweep call `0x2be4149` or the skip target `0x2be4243`.
  Executed for real with it: `NaiveDateTime::checked_sub_signed` `0x162a160` (slot `0x64e1270`), the chrono helpers
  it reaches `0x162a9a0` (slot `0x64e0f78`) and `0x16290d0` (slot `0x64e0aa0`), and the calendar-hour helper
  `0x1567ad0` (slot `0x64e0f58`). Hooked: the pending pass `0x3be8660` (slot `0x64e7900`, already executed in
  RE-001-i3914-l1-shared-pending-expiry-exec; arguments recorded), `Instant::now` `0x5c842e0`, the owner-set builder
  `0x2a8ccc0` (RE-001-i3914-l1-shared-owner-set-exec; arguments and the counter it is handed recorded), the error
  formatter `0x150d950` and the panic slots. Excluded: the rest of `0x2bdf8f0` (stack `+0x480` and `+0x1c0`
  are bound statically only), and the sweep itself (RE-001-i3914-l1-shared-agent-sweep-exec).

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-sweep-caller-exec
python3 -B $P/verify.py > work/sweep-caller.log; cmp work/sweep-caller.log $P/offline.log   # about 3 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test sweep_caller_115)
bash $P/rust_mutants.sh                                                                     # caught 10 of 10
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records.json and `src/node115-agent-erase-state/tests/sweep_caller_vectors.tsv`
(sha256 `989e79ca92db9e92c0d6fc9c9bf8da8a66023d778a20eb25ec8085e9f697ec22`). Without it both are checked for drift.

## Evidence

verify.py authenticates the ELF digest, the FDE `0x2bdf8f0..` containing the slice, the RELATIVE targets of the
six slots above plus `0x64e7908 -> 0x3be7fc0`, eleven anchor instructions (the five slot calls, `cmp bl, al` and
`je 0x2be4243`, the calls `0x5c842e0` and `0x2a8ccc0`, `sub rdx, 0xa4cb800`, the sweep call) and the 12-byte
fallback at `0x7bd538` = `(0xf6401a, 0, 0)`, 1970-01-01 00:00:00. Inputs: exchange at a heap address with the clock at
`+0x60` and the counter at `+0x4230`; stack `+0x18` = exchange, `+0x118` = exchange `+0x60`, `+0x480` = previous
time, `+0x1c0` = the pending-pass time; RBX = exchange.

Observed on every run:

1. The pending pass is called first with RDI = exchange `+0x3af0` (tracker), RSI = a copy of stack `+0x1c0`,
   RDX = exchange `+0x968`.
2. Both times are reduced to a delayed hour: `checked_sub_signed(10 s)`; if that fails or its date is below
   1970-01-01 (signed `cmp $0xf64019; jle`), the fallback midnight is used; then `0x1567ad0` takes the hour.
   1970-01-01 itself is not clamped. Equal hours (also on different days, or with time running backwards) jump
   to `0x2be4243`: no `Instant::now`, no owner set, no sweep, counter unchanged.
3. Different hours: the counter `n` at `+0x4230` is copied to stack `+0x300`, and `+0x4230` becomes
   `(n == u64::MAX ? u64::MAX : n + 1) % 40` before `0x2a8ccc0` is called with RDI = stack `+0x60`,
   RSI = exchange `+0x968`, RDX = &stack `+0x300` (the old value), RCX = exchange.
4. At `0x2be4149`: RDI = exchange `+0x3af0`, RSI = stack `+0x60` (the owner set), RCX = stack `+0x3f0`, a copy of
   the exchange clock, RDX = nonce floor = `max(max(ms, 0) - 172_800_000, 0)` where
   `ms = (days_from_ce - 719163) * 86_400_000 + seconds * 1000 + nanos / 1_000_000` (leap nanoseconds add up to
   1999 ms, as chrono's `timestamp_millis`).

Results (offline.log): 524 cases, 170 sweep and 354 skip, all equal to the independent Python model in verify.py.
Case groups: hour edges at ten seconds past the hour on four days (48), the epoch and its fallback (9), equal hours
on other days and backwards time (3), leap nanoseconds at second 59 (4), chrono range ends including the
`checked_sub_signed` failure at -262143-01-01 00:00:0x (6), floor boundaries 0, 1 ms, 2 days - 1 ms, 2 days,
2 days + 1 ms and sub-millisecond nanos (22), counter values 0, 1, 38..41, 79, 80, 2^32, MAX - 1, MAX (12) and
420 random cases over the whole chrono range. Ten alternative readings are each refuted by 3 to 170 cases
(records.json `variants`). Eight one-instruction target mutants each change 16 to 170 results; the identical-byte
control changes none.

Rust: `tests/sweep_caller_115.rs` replays all 524 rows: `advance_sweep` returns `None` or `Some(old)` and leaves
the same counter, the packed date from `node115_date_from_ce_days` equals the target input, and for sweep rows
`prune_nonces` with the exchange clock keeps exactly the values at or above the target's RDX. rust_mutants.sh
applies ten one-rule mutants to `cleanup.rs` and `nonce.rs`; all ten fail the test.

## Sources of the previous and pending times (static)

verify.py also binds the gate's first input. `0x2bdf8f0` has exactly one `call rel32` (`0x2bdf499`, a byte scan of
`.text`) and no RELATIVE slot. The caller is `State::begin_block` `0x2bdf270` (RE-010-node115-begin-block-identity).
At entry (`0x2bdf288..0x2bdf296`), `0x2bdf270` copies exchange `+0x60..+0x6b` to its stack `+0xa8`. That copy
is written nowhere else in the FDE. The function then builds the closure at `+0xc8` as (state, new-time pointer,
`&+0xa8`, flag) and passes it in RDI. `0x2bdf8f0` stores RDI at stack `+0x2f8` (`0x2bdf90e`). At
`0x2be28ee..0x2be2908` it copies `[[+0x2f8] + 0x10]` into stack `+0x480`, which `0x2be3ed3` reads.

A control-flow reachability check over the whole FDE covers the three later stores to `+0x2f8`
(`0x2be2f85`, `0x2be5901`, `0x2be9182`). None reaches either load, and none reaches the two indirect jumps
`0x2be1f0c` and `0x2be1ffb`, which count as reaching everything.

The address of `+0x480` is taken once, at `0x2be3b26`, and passed as RSI to `0x2bed270`. In that FDE RSI is parked
only in R14 (`0x2bed337`, restored at `0x2bed35c`/`0x2bed51b`) and read at `0x2bed3b6` and `0x2bed42d`. No
instruction there writes memory based on RSI or R14. The check does not trace the pointer past those registers;
the manual reading is that RSI is overwritten at `0x2bed3cc`/`0x2bed440` and R14 at `0x2bed44c`. Neither reaches
an argument register of a call first. The one call made while R14 still holds the pointer, `0x2bed447`, sees it only
as a callee-saved register. The gate's "previous time" is therefore the exchange clock before begin_block's update. Per
RE-010-node115-begin-block-identity, `+0x60` becomes the new time only when that time is later. Otherwise `+0x60` is
unchanged, both hours are equal and the sweep is skipped.

The time given to the pending pass (stack `+0x1c0`, read at `0x2be3eaa`/`0x2be3eb5`) has the same shape. It is
copied at `0x2be1dd0..0x2be1de9` from `[[+0x2f8] + 0x08]`, the closure's second field. That field is begin_block's
RSI (`0x2bdf423`), the new block time it compares with `+0x60` at `0x2bdf29e`. It is the requested time, not
the maximum stored in `+0x60`. Its stores are only `0x2be1ddf`/`0x2be1de9`. Its address is taken only at
`0x2bea07d` (RDX of `0x2dcf770`), and that site cannot reach `0x2be3eaa` in the CFG. No later `+0x2f8` store reaches
`0x2be1dd0`. A block time earlier than the stored clock therefore still drives the pending pass, while the gate
and the sweep use `+0x60`.

## Corrections during the work

The first vector set had two invalid input classes: a minimum day 878 days before chrono's -262143-01-01 and
`23:00:10 + 3600 s` written as second 86410. The target still ran: on the wrapped packed year it returned the floor
8210254007200000 where the model clamped to 0. Those inputs are outside `Moment::new`, so the vectors were
corrected to valid times (MIN_DAY -95746129, seconds normalised); no model rule changed. Leap nanoseconds outside
second 59 are likewise not in the vector set.

## Results and limitations

- The caller contract of `0x3be7fc0` is now executed on #115 bytes: the hour gate, the counter handed to
  `0x2a8ccc0` and stored, and the floor, tracker, owner-set and clock arguments. `advance_sweep` and the
  floor of `prune_nonces` agree on all 524 vectors. This supersedes the arithmetic-only check of
  RE-010-node115-part-l1-shared-01-proof for the gate and counter, and closes the floor gap noted in
  RE-001-i3914-l1-shared-agent-sweep-exec.
- Not covered: the code after `0x2be4243` and
  `0x2be414f`, Instant timing use, invalid chrono values (only valid `Moment`s are compared), unwinding.
  No byte identity, window or gate change is claimed.
- Next question: what `0x2bed270` (called with the exchange and the previous time at `0x2be3b26`) decides from the
  minute and second of the two clocks (`0x2bed3b6..0x2bed418`).
