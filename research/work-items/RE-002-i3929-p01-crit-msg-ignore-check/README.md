# RE-002 #11389 · base crit-msg ignore check at 0x1507f10 (1 relocation-qualified window, partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389); the function is first-party (`base`), so the window is tagged component
`foundation` with no dependency tag. No gate change. Companion of
[RE-002-i3929-p01-crit-msg-rmp-encoders](../RE-002-i3929-p01-crit-msg-rmp-encoders/) (same `Ignore` type).

This packet registers **1 relocation-qualified window, 3,047 bytes** (2,960 raw-equal bytes). Every relocation field
resolves to an equal referent: 15 callee-equal, 2 import-equal, 8 location-equal (match.py, `offline.log`).

| #115 | bytes | function |
|---|---|---|
| 0x1507f10 | 3047 | `base::is_ignored(&[Ignore], &NaiveDateTime, &str) -> bool` (name inferred) |

The part-list label (hl_nes_lib `Hash` Deserialize) names a neighbouring window, not this function.

## Observations (from #115)

- No direct caller. GOT slot 0x64e0af8 (found through its `.rela.dyn` addend) is called once, at 0x1509f76 inside
  0x1509b70 (4,485 B, uncompared, foundation part list), the critical-message logger: its strings include
  `label={}: {} ERROR >>> {} @@ {} @@ [n_logs_swallowed: {}]`, `Alerting if slack configured: `,
  `(not alerting because alerted recently)` and `Last load of FileModTimeTracker failed`.
- The call passes a slice (pointer, length) loaded from the logger state, a pointer to a 12-byte time and a `&str`,
  and keeps the `bool` result.
- Body: a loop over 40-byte records; for each, the three 32-bit words of the time are compared in order with
  record offsets 0x18 / 0x1c / 0x20 (signed, unsigned, unsigned: chrono `NaiveDate`, seconds, fraction) and only a
  time before `until` goes on; then a loop over the record's 24-byte strings at +0x8 / +0x10, an empty string
  counting as contained, and inlined `str::contains` (six calls to core's `simd_contains` closure 0x150cd90 plus the
  Two-Way searcher; panic locations in core `str/pattern.rs`).

## Source and build

`harness/` is the `base` crate of RE-002-i3929-p01-lock-site-name (codegen-units 16, no pad module) with this
function appended to `src/lib.rs` and called once from `main`:

```rust
pub fn is_ignored(ignores: &[Ignore], now: &NaiveDateTime, msg: &str) -> bool {
    ignores.iter().any(|ig| *now < ig.until && ig.required_matches.iter().all(|m| msg.contains(m.as_str())))
}
```

`Ignore` is the type of the encoder packet: `Ignore { until: NaiveDateTime, required_matches: Vec<String> }`.
rustc 1.95.0, ThinLTO, jemalloc through `alloc_dep`, crate versions as in `harness/Cargo.lock`. The body is compiled
from this source; no relocation value was taken from #115.

`sweep.sh` (raw output `sweep.log`, source variants written by `variants.py`) built two signatures, `now` by
reference and by value, at codegen-units 16 and 4, against a permissive survey packet that is not committed: all
four builds give the same 3,047-byte window, so the bytes do not decide between the two signatures.

## Inferences and limits

- The function name, the parameter passing of `now` (see above) and the exact closure shape are inferred; other
  sources with the same MIR are not excluded.
- The caller 0x1509b70 is not compared. Unwind is not compared here.

## Reproduce

`bash research/work-items/RE-002-i3929-p01-crit-msg-ignore-check/regen.sh` from the repository root (about one
minute). `offline.log` is the raw output of that script.
