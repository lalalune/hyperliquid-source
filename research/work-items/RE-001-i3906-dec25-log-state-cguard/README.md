# RE-001 #3906: log-state configure payload 0x1544b00 and `base/src/c_guard.rs`

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Body: the complete `.eh_frame` FDE `0x1544b00..0x1545388` (2,184 B). It is registered as
  `node115-foundation-3906-dec25-1544b00` in `research/byte-windows/fp-foundation-3906-dec25-log-state-payload.json`.
  [RE-001-node115-foundation-lazy-admission](../RE-001-node115-foundation-lazy-admission/README.md) names it as
  the log-state operation, the twin of the crit_msg payload `0x15444d0`
  ([RE-001-i3906-dec24-crit-msg-payload](../RE-001-i3906-dec24-crit-msg-payload/README.md)).
- Result: the semantics of `base/src/c_guard.rs` are recovered, and `src/node115-base` now implements them. The
  previous `OnceLock` guard panicked on any second set, which #115 does not do. The body is rebuilt **equal
  outside relocations**: 1,952 of 1,952 non-relocation bytes, 1,975 raw-equal, 58 relocation fields. Every call
  and GOT destination is checked. No progress gate changes.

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
- **CGuard `set(Some(settings))`** on a `CGuard<Option<LogSettings>>` (see the rebuild section).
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

## Rebuild (inferences from build controls)

`harness/` compiles to 2,184 B, equal to #115 outside relocations. It shares the lazy mutex and `Tracked::call`
of the crit_msg packet, and that packet's body `0x15444d0` still rebuilds byte-identically when its `call` uses
the spelling below (checked by editing its harness temporarily). Each finding came from a control build:

- **The guard holds a plain `T`.** #115 lowers the first comparison as `sete; sete; or; and`
  (`0x1544f36..0x1544f4c`) and reuses both flags in the second one (`0x1544f99`, `0x1544fa6`). The harness gets
  this when `CGuard<T>` stores `val: T`, `set` takes `T`, and the log state holds a
  `CGuard<Option<LogSettings>>`. In the generic `set`, `val == self.val` is then an unresolved
  `<T as PartialEq>::eq` that MIR inlining cannot expand. `Option::eq` is inlined later by LLVM, as an already
  optimized, branch-free body. With an `Option<T>` field, `Option<T>::eq` resolves in the generic body, MIR
  inlining expands it into branches, and the body is 2,200 B. This was found by bisection: with
  `-Zinline-mir=no` (the crit_msg sibling then breaks), and with `#[rustc_no_mir_inline]` on `set` (no change)
  and on an `Option` comparison wrapper (the flags appear). These were probes only; the recorded model uses
  neither.
- **The callee comes before the owner in `Tracked::call`.** #115 copies the 0x50-byte closure environment
  (`0x1544b11..0x1544b3d`) before it loads the owner (`0x1544b3d`). `(self.payload)(self.owner.value.lock()
  .get_or_insert_with(self.owner.init))` gives this order. `self.owner.with(self.payload)` loads the owner first
  and differs in exactly those 42 bytes (`+0x11..+0x41`). Binding the payload with `let` first and then calling
  `with` does not change this. The field order and `repr` of `Tracked` do not change it either.
- **Copy before the lock.** In `with`, the one-statement `f(self.value.lock().get_or_insert_with(self.init))`
  keeps the copy ahead of the lock. The `lock_slow` landing pad `0x1545284` drops it.
- **Direct handle call.** The constructor is called directly (`E8`), so it is crate-private. A `pub` function
  is reached through the GOT.
- **Field order.** The handle is declared first. Drop glue follows declaration order, while the layout keeps the
  settings at +0x00.
- **Table drop.** The table drop `0x1553530` is out of line, and the cleanup at `0x1545299` treats it as unable
  to unwind (no terminate pad). In the harness this needs the `hashbrown::raw` instance in the payload's unit
  (two codegen units) plus a second owner of the drop (`log::reset`, a build device).
- **Helpers.** Seven helper FDEs compile equal outside relocations: `0x154f450`, `0x1552ab0`, `0x15528b0`,
  `0x1552670`, `0x1553530`, `0x15e0ef7` and `0x15e0e91` (1,347 B). All seven were already registered, so they
  corroborate the types but add no new credit.
- **Controls.** `--cfg neg_option_val` (the earlier `Option<T>` model) compiles to 2,200 B and is rejected.
  `--cfg neg_owner_first` (a call through `with`) is rejected on the 42 bytes at `+0x11`.
- **Destinations.** `records.json` checks the named callees: `parking_lot` lock/unlock slow paths, `LogSettings::eq`,
  the handle constructor `0x15a6510`, the table drop, both `assert_failed` instances, `panic_fmt` and
  `_Unwind_Resume`. It checks all 35 GOT slots and the four read-only literals. The eight remaining data fields
  point at the five `Location` records and the two `Debug` functions, which the static check pins.

## Limits

The names `CGuard`, `n_set`, `frozen`, `Logger`, `Entry` and `reset` are inferred; the module and file names
come from the panic locations. The logger handle, the sink and the table key/value types are stand-ins with
the observed sizes and offsets only. The bodies are unlinked, so the match covers code bytes outside relocations, not the linked image.
`src/node115-base` changes only `CGuard`: it now holds a plain `T`, and `new` takes the initial value. That
initial value is an assumption, since only the log state with `None` is observed. The Cargo graph is
unchanged, and no progress gate changes.

## Reproduce

    p=research/work-items/RE-001-i3906-dec25-log-state-cguard
    python3 -B $p/verify.py --self-test     # static: 42 instructions, 8 slots, 5 locations, 19 call sites, 59
                                            # corruptions; records: 9 body/relocation corruptions
    python3 -B $p/verify.py --rebuild       # two identical builds, empty CARGO_HOME; body equal outside
                                            # relocations; 2 source controls rejected; 7 helpers
    python3 -m unittest tests/test_foundation_i3906_dec25_log_state_cguard_115.py
    CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml \
        --test c_guard --test integration

`offline.log` is one run of these commands. `MANIFEST.sha256` pins every other file of the packet and the
reconstruction. The log is left out because it records the manifest test itself.
