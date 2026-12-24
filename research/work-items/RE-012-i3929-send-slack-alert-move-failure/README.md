# RE-012 #3929: `send-slack-alert` when the publishing `mv` fails

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading of the target and offline builds only. The capture was not executed.

The [default-write panic packet](../RE-012-i3929-send-slack-alert-default-write-panic/README.md)
left one row open: the error texts of the move `0x1502da0` and its shell
runner `0x1535fd0`. Without them, a default tracker whose publication failed
was refused with exit 4. #115 unwraps the same error at `crit_msg.rs:766/767`
and exits 101. This packet maps those texts and the runner's command line for
output tag 0. The reconstruction now runs the move as #115 does and panics
with the node's text.

## What #115 does

**The move result is returned unchanged.** `0x15024a0` calls the move last
(slot `0x64e0a00`, `0x150264b`). It frees the staged path, keeps `rax`
(`0x1502651..0x1502669`) and returns (`0x150267d`). The writer then reaches the
unwrap traced in the default-write panic packet. All its frames are cleanup or
none up to `lang_start_internal`, which returns status 101.

**The move `0x1502da0`** takes the staged path and the destination.

- It reads the staged path's metadata (slot `0x64e0930` → `0x5c9c810`). On the
  error tag 2 (`0x1502dd5`), it drops the io::Error (`0x150c590`, `0x1502ee0`).
  It then formats `mv {}` (`0x446b0f`) with the staged path through the `{}`
  template `0x43b857` (`0x141e3a0`) and builds an anyhow error from the String
  (`0x14cbdd0`). So the text is `mv {staged}`, with no io text.
- Otherwise it passes three words, `mv` (`0x465a0c`, length 2), the staged path
  and the destination, to the renderer `0x15b0450` with flag 0. Per
  [RE-012-node115-startup-join-15b0450](../RE-012-node115-startup-join-15b0450/README.md),
  the renderer drops blank words and joins the rest with `shlex::try_join`.
  The move stores output tag 0 (`0x1502e81`) and calls the runner (slot
  `0x64e0a20`). The runner's result is returned after the text is freed.

**The runner `0x1535fd0` with tag 0** (tag at `+0x18`, `0x1535fe9`):

1. It formats `shell_rs_out/{}` (`0x446bb2`) with a fresh name and passes it
   to the staging path `0x1502f90` (`0x153604c`). It prepares the result with
   `0x15020f0` (`0x1536072`), whose error is `ensure_dirs {}: {}`
   (`0x1500b90` at `0x15021b5`). That error is returned as is.
2. Text that contains `2>&1` (`0x45a0f0`, length 4, test `0x1531e30`) is used
   unchanged. Otherwise text that starts with `(` or ends with `)`
   (`0x1536100`, `0x153610a`) gives `invalid cmd: {}` (`0x43cad9`). For tag 0
   the rest is wrapped as `({}) > /dev/null 2>&1` (`0x44e478`, `0x1536190`).
3. It builds `Command::new("/bin/sh")` (`0x466adc`, length 7, slot
   `0x64e0ee0`) with the arguments `-c` (`0x466ada`, length 2) and the wrapped
   text (slot `0x64e0ee8`). It spawns with default Stdio 0 and needs-stdin 1
   (`0x5c84a40`, `0x153628b..0x1536292`). Inference: these are std's
   `Command::spawn` arguments, so stdio is inherited.
4. A spawn error gives `spawn error {}: {}` (`0x43367f`, in `0x1536620`). A
   wait error (`0x5c94a80`) gives `wait error {}: {}` (`0x438878`, in
   `0x15366a0`). A nonzero raw wait status (`test ebx, ebx` at `0x1536403`)
   gives `Shell::wait_inner failed, cmd: {}` (`0x4345c9`, `0x1536511`). Each
   `{}` is the wrapped text, through String Display `0x1500960`. The io::Error
   uses its Display.
5. All three go through `0x153dd10`, the same `format_err` shape as
   `0x150d950` (`as_str` fast path or `alloc::fmt::format` and then
   `0x14cbdd0`). So the anyhow error has no source, and its Debug output in
   the unwrap message is the text alone.

Words that shlex leaves unquoted contain none of `(`, `)`, `>` and `&`. So for
paths made of `[A-Za-z0-9+./:@]_-]`, the text is `mv {staged} {destination}`.
That text always takes the wrapping branch, and the shell runs
`(mv {staged} {destination}) > /dev/null 2>&1`. The generated staging names
(`YYYY-MM-DD_HH:MM:SS[.frac]_word`) use only those characters.

So when `mv` is not on `PATH`, `/bin/sh` exits 127 and a fresh `cham_dir`
gives:

```
<empty line>
thread 'main' (<pid>) panicked at base/src/crit_msg.rs:766:13:
called `Result::unwrap()` on an `Err` value: Shell::wait_inner failed, cmd: (mv <cham_dir>/tmp/fu_write_string_to_file_tmp/<name> <cham_dir>/file_mod_time_tracker/crit_msg_ignore.json) > /dev/null 2>&1
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
```

The exit status is 101. The staged `[]` and `tmp/shell_rs_out` stay behind,
and no tracker is published.

## Implementation

| Change | File |
| --- | --- |
| `rendered_text` joins the words when every word is shlex-unquoted (shlex 1.3.0 `unquoted_ok`) and otherwise returns `None`. `discard_wrapped` follows the three text branches. `run_discarding` runs `/bin/sh -c` with the wrapped text and inherited stdio, and returns the three runner texts. Words that would be quoted fall back to `execute`. That move has the same effect but not the node's error text. | [publish.rs](../../../src/node115-db/src/db_home/publish.rs) |
| The send-slack-alert writer uses `run_discarding`. | [main.rs](../../../src/hl-node/src/main.rs) |
| `anyhow_write_error` also accepts `mv {staged}`, the runner's `ensure_dirs` of `tmp/shell_rs_out`, and the three runner texts whose command is `(mv {staged} {tracker}) > /dev/null 2>&1`. `staged` must lie below `{cham_dir}/tmp/` or its `/tmp/` fallback. | [send_slack_alert.rs](../../../src/hl-node/src/send_slack_alert.rs) |

Tests:

- 7 runner tests in [tests/shell_runner.rs](../../../src/node115-db/tests/shell_runner.rs):
  rendering, shlex-quoted words, blank words, the three wrapping branches, a
  successful shell move, a failed one (ENAMETOOLONG, exact text), and a
  quoted-word fallback that must not produce the node's text.
- 1 lib test with 7 accepted and 8 rejected texts.
- 1 integration test,
  `a_failed_publishing_move_panics_with_the_wrapped_shell_command`, in
  [tests/send_slack_alert.rs](../../../src/hl-node/tests/send_slack_alert.rs).
  It checks the exact stderr with the child's pid, exit 101, the staged bytes
  and that no tracker was published.

## Reproduce

```sh
d=research/work-items/RE-012-i3929-send-slack-alert-move-failure
python3 $d/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml --test shell_runner --test file_publication
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
bash $d/cli.sh work/target/release/hl-node
```

`check.py` authenticates the target and checks the exact FDEs of the move,
the runner and the writer. It checks 62 instruction anchors, 11 data records
(the templates, `mv`, `2>&1`, `-c/bin/sh`) and 9 RELATIVE slots. It then
flips one bit at each of 73 positions and moves each slot. Each change must be
reported exactly once. [offline.log](offline.log) holds the actual output. It
also has a negative control: with the previous direct `execute`, the
integration test fails with exit 4 instead of 101.

## Not claimed

- shlex quoting was not modelled here. A path with another character still
  moved, but its failure kept the exit-4 refusal. This is closed by
  [RE-012-i3929-send-slack-alert-shlex-quoting](../RE-012-i3929-send-slack-alert-shlex-quoting/README.md),
  which replaced the quoted-word fallback test.
- `invalid cmd` and the `2>&1` branch are unreachable from this command with
  unquoted words. They are modelled but not run through `hl-node`. The
  renderer error (`0x14cca10`) needs a NUL byte in a path, which Linux paths
  cannot contain.
- Output tags 1 and 2 (`0x466ac0`, the `0x64f01d8` Once) are not mapped.
- The substring test `0x1531e30` is named from its needle/haystack arguments
  and its result use. Its body is not decoded.
- No byte equivalence is claimed, and no progress gate changes. `execute`
  and its callers (the EVM restore) are unchanged.
