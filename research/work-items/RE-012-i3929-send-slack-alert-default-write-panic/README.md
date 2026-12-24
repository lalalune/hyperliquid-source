# RE-012 #3929: `send-slack-alert` when a default tracker cannot be written

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading of the target and offline builds only. The capture was not executed.

The [send-slack-alert packet](../RE-012-i3929-send-slack-alert/README.md) left
one row open. When a default tracker write fails, #115 unwraps at
`crit_msg.rs:766/767`, but the reconstruction refused with exit 4 instead. It
also ran the writer steps in the wrong order: it staged the file before
preparing the tracker directory, so an unwritable `cham_dir` left a staged file
at the `/tmp` fallback. This packet maps the failure path from the writer to
the process exit.

## What #115 does

**The writer prepares the directory first.** `0x1504c10` (and the same code in
`0x1504330`) tests the tracker's parent with `is_dir` (slot `0x64e0928`,
`0x1504f36`). It creates the parent with `DirBuilder` mode `0x1ff`, recursive
(`0x1504f40..0x1504f58`, slot `0x64e0940`). On a creation error it calls
`0x1500b90` (`0x1504f69`) and jumps past the `write_bytes_to_file` call at
`0x1504f86` (`0x1504f6e`). So nothing is staged.

**The errors are anyhow message errors.** `0x1500b90` formats
`ensure_dirs {}: {}` (`0x431532`) with the path and the io::Error Display
(slot `0x64df4b0`). It passes the result to anyhow `format_err` `0x150d950`
and then drops the io::Error (`0x1500bda`). The staged-write error `0x15026e0`
does the same with `write_bytes_to_file {}, {}: {}` (`0x43caba`). `0x150d950`
uses the `as_str` fast path (`0x14cbe40`) or `alloc::fmt::format`
(`0x141e3a0`) followed by `0x14cbdd0`. Either way the error has no source, so
its Debug output is the message alone.

**The unwrap.** The state initializer `0x150c020` passes a caller Location to
each tracker constructor: `0x63fc1b8` (`base/src/crit_msg.rs:766:13`) before
`0x154a360`, and `0x63fc1d0` (`767:13`) before `0x1549e20`. Each constructor
keeps it in `r12` (`0x154a371`, `0x1549e31`) and hands it both to its writer
(`rcx`) and to `unwrap_failed` `0x1680c30` (slot `0x64df6a0`, `r8`). The other
arguments are the 43-byte message `0x467008` and the Debug vtable `0x63fddd8`.
That vtable has drop `0x154f290`, size 8, align 8, and anyhow::Error Debug
`0x1457040`. The sites are `0x154a7b2` (ignores) and `0x154a272` (acks).

**No catch before the executor.** All 11 call-site rows on the path are cleanup
or none, from the unwraps through `0x150c020`, the lock holder `0x1544990`
(initializer call `0x15449cf`), the worker `0x154bec0`, the sink `0x150b310`
and the case's sink call `0x2ae5d61` in `0x2ae41e0`.
[RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md)
covers the rest: `0x2ae41e0` unwinds to Rust `main` and to
`lang_start_internal`, whose catch returns status 101 (`mov ebx, 0x65`,
`0x5c99f92`). The holder's pad releases the lock byte (`0x1544ad1`). The
worker's pad drops the holder guard `0x156f3b0`, as the normal path does at
`0x154c059`. Inference: a balanced pop prints nothing.

**The hook text.** #115 installs no hook (RE-008), so std 1.95.0 (rustc
`59807616`, the same commit as the build toolchain) prints template
`0x434fac`: `\nthread '{name}' ({id}) panicked at {location}:\n{msg}\n`. On a
first panic with the backtrace style Off, it adds the note `0x949141`. `id` is
the OS thread id. Inference: the case runs on the main thread, where that id
equals the pid. A local rustc 1.95.0 `unwrap` printed the same layout with the
tid.

So with `RUST_BACKTRACE` and `RUST_LIB_BACKTRACE` unset, an unwritable
`cham_dir` gives:

```
<empty line>
thread 'main' (<pid>) panicked at base/src/crit_msg.rs:766:13:
called `Result::unwrap()` on an `Err` value: ensure_dirs <cham_dir>/file_mod_time_tracker: Permission denied (os error 13)
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
```

The exit status is 101. The 5-second sleep is not reached. Any loader reports
made before the failure (an undecodable ignore list, then a failed ack write)
are printed first.

## Implementation

| Change | File |
| --- | --- |
| The writer closure calls `ensure_dirs` on the tracker path before `Staging::write_bytes_to_file`. | [main.rs](../../../src/hl-node/src/main.rs) |
| `UNWRAP_SITES` and `UNWRAP_MESSAGE` hold the Locations and the message. `anyhow_write_error` accepts only the two grounded texts: `ensure_dirs` of the tracker's own parent, and `write_bytes_to_file` naming the tracker path. `Plan::Panicked` carries the earlier report lines. `Failure` separates a panic from a refusal. `panic_report` formats the hook text. | [send_slack_alert.rs](../../../src/hl-node/src/send_slack_alert.rs) |
| A panic prints the hook text and exits 101. With a backtrace enabled, or for an unmapped failure, the command is refused with exit 4. | [main.rs](../../../src/hl-node/src/main.rs) |

Tests: 4 new or renamed lib tests and 1 new integration test,
`an_unwritable_cham_dir_panics_at_the_ignore_tracker_line_and_exits_101`, in
[tests/send_slack_alert.rs](../../../src/hl-node/tests/send_slack_alert.rs).
The integration test checks the exact stderr with the child's pid for
`RUST_BACKTRACE` unset and `0`, exit 4 for `1`, and that no staged file
exists at the `/tmp` fallback. It skips itself when permission bits do not
bind (root).

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert-default-write-panic/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
bash research/work-items/RE-012-i3929-send-slack-alert-default-write-panic/cli.sh work/target/release/hl-node
```

`check.py` authenticates the target. It checks 54 instruction anchors, 9 data
records (templates, the note, both Location words and the vtable layout) and
11 RELATIVE slots. It also checks the 11 LSDA rows, using the RE-008
classifier (imported, not copied). It then flips one byte at each of 63
positions, moves each slot, and feeds in one fake catching row. Each change
must be reported exactly once. [offline.log](offline.log) holds the actual
output of these steps. It also has a negative control: the build without the
writer's `ensure_dirs` fails the integration test, because a staged file
appears at `/tmp/tmp/<home>/hl/tmp`.

## Not claimed

- Backtrace output, from the hook (`RUST_BACKTRACE` set) or from anyhow
  (`RUST_LIB_BACKTRACE`), is not reconstructed. These runs are refused.
- The `mv` failure texts (`0x1502da0`, runner `0x1535fd0`) are not mapped.
  Such a failure is still refused, and the refusal does not print the loader
  reports made before it.
- Drops during unwinding outside the traced pads, such as the runtime's, are
  not traced. The thread name and id come from the reconstruction's own main
  thread.
- No byte equivalence is claimed, and no progress gate changes. The other
  `hl-node` integration test targets were not rerun. `main.rs` changed only
  in the `send-slack-alert` arm.
