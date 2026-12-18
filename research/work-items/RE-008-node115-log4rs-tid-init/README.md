# log4rs pattern-encoder TID thread-local lazy init (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Upstream code: dependency `vendored-crates` (log4rs 1.3.0, thread-id 4.2.2),
component `foundation` like the other log4rs windows. Found on the abci part list (#3923); not abci code.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks, log4rs =1.3.0 from crates.io) builds a
function that equals `0x4738140..0x4738195` (85 B) outside its relocation fields; `verify.py` binds every field
(`offline.log`): four thread-local offsets (two TLS slots, mapped one to one) and the `pthread_self` import slot.
65 of 65 bytes outside relocation fields are equal. `--two-builds` rebuilds and finds 1,777 named functions identical.

## Observed

- `0x4738140` is the lazy initialiser of a `thread_local!` value: it takes `Option<&mut Option<usize>>`, uses the given
  value or calls `pthread_self`, stores it at TLS `fs:-0x528` and sets the state byte at `fs:-0x520`.
- Its only reference is the `LocalKey` static at `0x64945f8`, loaded at `0x4738819` in log4rs `FormattedChunk::encode`
  (`0x47385a0`) and passed to `LocalKey::with` (`0x474a370`).
- log4rs 1.3.0 `src/encode/pattern/mod.rs:140` declares `thread_local!(static TID: usize = thread_id::get())`, and
  thread-id 4.2.2 `get()` is `libc::pthread_self() as usize` on Linux. In the harness the function is the
  `FnOnce::call_once` symbol of that initialiser.

## Inferred, not proven

- The harness reaches the initialiser through `PatternEncoder::encode` with a `{I}` pattern; the node pattern string is
  not checked here. Only this one function is claimed.

## Replay

```sh
python3 -B research/work-items/RE-008-node115-log4rs-tid-init/verify.py
python3 -B research/work-items/RE-008-node115-log4rs-tid-init/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_log4rs_tid_init_115.py
```

The build needs log4rs 1.3.0 and its dependencies in the local cargo registry (`cargo fetch` in `harness/` once). No gate changes.
