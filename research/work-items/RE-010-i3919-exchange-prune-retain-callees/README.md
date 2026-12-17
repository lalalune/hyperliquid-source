# RE-010 exchange begin-block hook 0x2dcf770 and its callees 0x24c2af0 and 0x239afd0 (timestamp prune)

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

| FDE | Function | Bytes | Outside operands | Relocation operands |
| --- | --- | ---: | ---: | ---: |
| 0x24c2af0..0x24c3044 | `VecDeque<([u8; 20], NaiveDateTime)>::retain` | 1,364 | 1,280 / 1,280 | 21 (84 bytes) |
| 0x239afd0..0x239b31b | `btree_map::ExtractIf<[u8; 20], NaiveDateTime, _>::next` | 843 | 815 / 815 | 7 (28 bytes) |
| 0x2dcf770..0x2dcfb59 | hook (probe `prune` with `Store::retain` and `Store::shrink` inlined) | 1,001 | 973 / 973 | 7 (28 bytes) |

All three complete FDEs match outside their relocation operands (relocation-qualified, not raw-equal). Source: `probe/`
(MIT, rustc 1.95.0, chrono 0.4.38 from `src/node115-base/vendor`, opt-level 3, overflow checks, 16 codegen units,
thin LTO), the same workspace shape as the [btree-collect packet](../RE-010-i3919-exchange-btree-collect-235b5b0/).
Every operand is bound in `bindings.json`:

* GOT slots by their `R_X86_64_RELATIVE` value, each equal to the start of an already registered window:
  `duration_from_seconds` 0x15ed960 (`node115-fp-foundation-cadence-15ed960`), `NaiveTime::overflowing_add_signed`
  0x162a9a0 and `NaiveDate::add_days` 0x16290d0 (`node115-ovf-vendor-…`), `core::panicking::panic` 0x1680e60.
* Direct calls by destination: `remove_kv_tracking` 0x1d5c580 (registered `node115-rust-vendor-w8-rust-alloc-1d5c580`);
  in the hook `VecDeque::retain` 0x24c2af0 and `ExtractIf::next` 0x239afd0 (this packet), `Vec::from_iter` 0x235b5b0
  twice (`node115-fp-exchange-btree-collect-235b5b0`), `btree_map::IntoIter::dying_next` 0x2441210 twice
  (`node115-rust-vendor-w5-rust-alloc-2441210`) and `_Unwind_Resume` 0x63f0a50.
* Data: the 12-byte `NaiveDateTime::MAX` constant at 0x4679d0 (three `lea` per use, the pointer select of
  `unwrap_or(MAX)`), the `assertion failed: i < self.len()` message at 0x457ee0 and its `Location` at 0x64315c0
  (`library/alloc/src/collections/vec_deque/mod.rs` line 971, column 9; length, line and column equal the object).

The controls reject all 3,208 single-bit byte flips (3,068 as instruction mismatch, 140 as linked operand) and all
35 renamed source symbols. Two clean builds agree. Raw output: `offline.log`.

## What closed the residual

Earlier probes (notes in the [cooldown packet](../RE-010-i3919-exchange-cooldown-max-fallback/) `probe3` and the
btree-collect packet) left both functions with the same residual: the target copies the 12-byte timestamp to the stack
*before* the `duration_from_seconds` call, the probe after it. The deciding source shape is a helper in another
crate that converts the seconds itself:

```rust
pub fn add_seconds(time: &NaiveDateTime, secs: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(base::duration_from_seconds(secs).as_nanos()
        .min(i64::MAX as u128) as i64)).unwrap_or(NaiveDateTime::MAX)
}
```

The receiver copy of `checked_add_signed(self, ..)` is evaluated before its argument, so the copy precedes the call.
The predicate is `add_seconds(t, *secs) > *now`. `Store::retain` wraps it as `v.retain(|(k, t)| f(k, t))` in the
`VecDeque` arm and as `m.retain(move |k, t| f(k, t))` in the map arm. The `move` puts the captures directly in the
`ExtractIf` predicate (one indirection less), which the target shows at 0x239afd0.

The hook closes with the shrink as its own method called at the end of *each* match arm:

```rust
fn shrink(&mut self) {
    if let Store::Large(m) = self && m.len() < 32 {
        *self = Store::Small(std::mem::take(m).into_iter().collect());
    }
}
```

This gives the target layout: a variant re-check after the `VecDeque` arm, two copies of the collect and in-place
map drop (one per arm) and the assignment landing pad. A single shrink after the match, or the shrink only inside the
map arm, gives 691 to 725 bytes (one copy; scratch harness, not archived).

Negative results measured on the way (instruction-diff lines against the target, scratch harness, not archived as
packet output): copying the timestamp first in the closure (`let t = *t`, `|_, &t|`, `clone`) copies twice (diff 89,
1,402 bytes); a by-value `saturating_add(*t, delta)` gives 1,070 bytes; a generic `saturating_add_with(t, || delta)`
gives 1,337 bytes; capturing `secs`/`now` directly in both arms (no `Store::retain` wrapper) fixes `ExtractIf::next`
but breaks `VecDeque::retain` (1,397 bytes).

## Observations

* The only direct caller of the hook is 0x2bea088, inside the begin-block body FDE 0x2bdf8f0..0x2beafa1
  (`src/exchange/src/begin_block.rs`; `offline.log`).
* The only direct caller of 0x24c2af0 is 0x2dcf812 and of 0x239afd0 is 0x2dcf9d6, both in the exchange
  begin-block hook FDE 0x2dcf770..0x2dcfb59 (see the btree-collect packet for the hook layout).
* The duration helper is reached through GOT slot 0x64e0f70, twice in 0x24c2af0 (two copies of the loop body) and
  once in 0x239afd0, consistent with the foundation cadence `duration_from_seconds` window.

## Inferences and unknowns

* Type, field, crate and function names are inferred; the crate split (`support`, `base`) is a model that
  reproduces the inlining, not a recovered crate graph.
* Which named begin-block hook 0x2dcf770 is remains unknown; its arguments are `exchange + 0x4100` (the store),
  the `Option<f64>` payload at `+0x3870` and the block time (see the btree-collect packet).
* This adds three exchange windows (3,208 bytes); none was registered before. Exchange identity stays open.

## Reproduce

```bash
python3 research/work-items/RE-010-i3919-exchange-prune-retain-callees/verify.py
(cd research/work-items/RE-010-i3919-exchange-prune-retain-callees && sha256sum -c MANIFEST.sha256)
```

`verify.py` builds twice under `work/exchange115/prune-retain/` (offline, `cargo +1.95.0`). It needs the vendored
chrono and the toolchain only.
