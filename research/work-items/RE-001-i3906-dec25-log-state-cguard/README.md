# RE-001 #3906: log-state configure payload 0x1544b00 and `base/src/c_guard.rs`

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Body: the complete `.eh_frame` FDE `0x1544b00..0x1545388` (2,184 B), which is not yet registered.
  [RE-001-node115-foundation-lazy-admission](../RE-001-node115-foundation-lazy-admission/README.md) names it as
  the log-state operation, the twin of the crit_msg payload `0x15444d0`
  ([RE-001-i3906-dec24-crit-msg-payload](../RE-001-i3906-dec24-crit-msg-payload/README.md)).
- Result: the semantics of `base/src/c_guard.rs` are recovered, and `src/node115-base` now implements them. The
  previous `OnceLock` guard panicked on any second set, which #115 does not do. The body is **not** byte-matched:
  the best model compiles to 2,200 B. No byte window is added and no gate changes.

## Observations (verify.py)

- **State layout.** The payload locks the owner's byte at +0x48 and reads its value at +0x50. That value is
  an `Option` of a 0xe8-byte state whose None is `0x8000000000000002`. The initializer `0x150c1e0` writes `MIN+1`
  at +0x00, 0 at +0x50, false at +0x58 and `MIN+1` at +0x60. In order, those are an `Option<LogSettings>`, a `u64`
  count, a `bool` flag and an `Option<Logger>` (0x88 B). The derived Debug `0x15528b0` gives the settings fields
  in order: `level`, `err_fln`, `stdout_fln`, `throttle`, `log_to_stdout`, `n_overflow_files` and `custom_dir`.
  That order matches `src/node115-base/src/log_settings.rs`.
- **Logger.** If a logger exists, `LogSettings::eq(logger, settings)` (`0x1552ab0`) must hold. Otherwise the call
  site reaches `assert_failed` through slot `0x64e0f40`, with the template `"{}, {}"` at `0x43565c` and
  `base/src/log/state.rs:35:17`. Without a logger the settings are cloned and passed to the handle constructor
  `0x15a6510`, and the 0x88-byte result is stored. The old value is dropped in this order: handle `Arc` (+0x50,
  `lock dec`, `drop_slow` through `0x64e0f48`), the three strings, then the optional table (`0x1553530`).
- **CGuard `set(Some(settings))`.**
  - `0x1544f2e..0x1544f71`: when the new value equals the held one (both None, or `eq` true), the payload drops
    the argument and unlocks without any further check.
  - `0x1544f7e`/`0x154518b`: a nonzero flag panics with `"{}, {:?}"` of the count (`u64` Display through
    `0x64df6c8`) and the held value (`0x1552670`), at `c_guard.rs:25:9`.
  - Count 0 (`0x1544fab`) drops the old value and moves the new one in.
  - A nonzero count compares again. The mismatch reaches `assert_failed` (slot `0x64e0f50`) at `c_guard.rs:27:13`.
  - The count is then incremented with an overflow check (`c_guard.rs:31:9`). `cmp rcx, 0x64; jae` on the old
    count panics with the 29-byte literal `CGuard was set too many times` (`0x466fc5`, passed as 29·2+1 = `0x3b`)
    at `c_guard.rs:32:9`.
- The two assert_failed slots, `Arc::drop_slow`, `panic_fmt`, the add-overflow panic, the u64 Display and the
  parking_lot slow paths are resolved through `.rela.dyn`, and each of them starts an FDE. All 19 rows of the
  LSDA call-site table are pinned.

## Consequence for the reconstruction

An equal set returns early, so the `assert_eq!` is reached only with a differing value and always fails. Through
`set`, the count therefore never exceeds 1 and the 100-set check cannot fire. `CGuard<T>` in
`src/node115-base/src/guards.rs` now follows this order, and `tests/c_guard.rs` covers it. The tests check
the initial state, equal and repeated sets, the frozen panic text (`0, None`, `1, Some(3)`), the `assert_eq!`
text, that a failed set leaves the guard unchanged, and controls against the old model. The writer of the
flag is not located. `freeze()` exists so the established panic can be tested, and this is recorded as an
assumption. `try_set` and `AlreadySetError` had no #115 basis and are removed; only the integration test used
them. The source pin in `RE-001-i3906-foundation-rebuild-peer-remove/provenance.json` was already stale for 14
of its 253 inputs and is a historical snapshot.

## Rebuild state (inferences from build controls; not a match)

`harness/` is the closest model. It shares the lazy mutex and `Tracked::call` of the crit_msg packet, and that
packet's body `0x15444d0` still rebuilds byte-identically when its `with` uses the spelling below. Each finding
came from a control build:

- **Copy before the lock.** #115 copies the 0x50-byte closure environment to the stack *before* the lock
  (`0x1544b11..0x1544b38`), and the `lock_slow` landing pad `0x1545284` drops that copy. The plain spelling
  `let mut v = lock(); f(v.get_or_insert_with(init))` moves `f` after the lock (MIR `_5 = move _2` in the
  locked block), and InstCombine then folds the pre-lock copy into the `readonly` argument. The one-statement
  `f(self.value.lock().get_or_insert_with(self.init))` evaluates the callee first and reproduces the #115
  placement.
- **Direct handle call.** The constructor is called directly (`E8`), so it is crate-private. A `pub` function
  is reached through the GOT.
- **Field order.** The handle is declared first: drop glue follows declaration order, while the layout keeps the
  settings at +0x00.
- **Table drop.** The table drop `0x1553530` is out of line, and the cleanup at `0x1545299` treats it as unable
  to unwind (no terminate pad). In the harness this needs the `hashbrown::raw` instance in the payload's unit
  (two codegen units) plus a second owner of the drop (`log::reset`, a build device).
- **Result.** These choices give 2,200 B with every call kind and count equal. Seven helper FDEs compile equal
  outside relocations: `0x154f450`, `0x1552ab0`, `0x15528b0`, `0x1552670`, `0x1553530`, `0x15e0ef7` and
  `0x15e0e91` (1,347 B). All seven are already registered, so this is corroboration of the types, not new credit.
- **Still open.** #115 lowers the first `Option` comparison as `sete; sete; or; and` and reuses both flags in the
  second comparison. The harness branches instead. The following were tried with no effect: operand order, an
  `if !=` body, the order of the count branches, `as_ref()` comparisons, a `bool` result, and `#[inline]`
  variants. A discriminant-first spelling gives the `or`, but that is a hypothesis probe and not the recorded
  model. A derived Option-shaped enum is worse (2,292 B).

## Limits

The names `CGuard`, `n_set`, `frozen`, `Logger`, `Entry` and `reset` are inferred; the module and file names
come from the panic locations. The logger handle, the sink and the table key/value types are stand-ins with
the observed sizes and offsets only. The harness bodies are unlinked, and its body is not claimed as matched.
`src/node115-base` changes only `CGuard`. Its Cargo graph is unchanged, and no progress gate or byte-window
total changes.

## Reproduce

    p=research/work-items/RE-001-i3906-dec25-log-state-cguard
    python3 -B $p/verify.py --self-test     # 42 instructions, 8 slots, 5 locations, 19 call sites; 59 corruptions
    python3 -B $p/verify.py --rebuild       # two identical builds, empty CARGO_HOME; body open at 2,200 B; 7 helpers
    python3 -m unittest tests/test_foundation_i3906_dec25_log_state_cguard_115.py
    CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml \
        --test c_guard --test integration

`offline.log` is one run of these commands.
