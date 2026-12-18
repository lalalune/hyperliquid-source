# RE-013 i3924: fee trial days::later helper (1 window, 42 B)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **fees**. Static analysis only; the node binary was never run.

## Result

`crate/` is an MIT crate built with rustc 1.95.0 (opt-level 3, overflow checks, thin LTO, 16 codegen units,
chrono 0.4.38 from `src/node115-base/vendor`, `--emit-relocs`). The node FDE `0x1506a00..0x1506a2a` (42 B) equals
the rebuilt `days::later` outside its 4 relocation fields, and every relocation destination is shown equal by
content (0 unproven). `offline.log` is the raw output of `verify.py --write` and `--build`.

```rust
pub fn later(date: NaiveDate, days: u32) -> NaiveDate { date + TimeDelta::days(days.into()) }
```

## Observations

- The only caller is an indirect call through GOT slot `0x64e0aa8` at `0x3c186c0`, inside the registered
  `start_fee_trial` window `0x3c18390` (component fees, packet `RE-004-node115-start-fee-trial`, whose source
  already models this helper as `days::later`). So the window is attributed to **fees**, not action-dispatch
  (it was allocated to action-dispatch-p01 by address proximity only).
- Body: a negative `i32` view of `days` panics with chrono's "`NaiveDate + TimeDelta` overflowed" message
  (Location chrono/src/naive/date/mod.rs:1909:38); otherwise chrono's out-of-line `add_days` (`0x16290d0`) and a
  `None` check that takes the same panic.

## Unknowns

- The real crate and module that hold this helper in the node are not established; the name `days::later` is ours.

Reproduce: `python3 research/work-items/RE-013-i3924-fee-trial-days-later/verify.py --build`.
