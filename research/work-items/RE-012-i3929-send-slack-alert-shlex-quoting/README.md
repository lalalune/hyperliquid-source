# RE-012 #3929: shlex quoting of the `send-slack-alert` publishing `mv`

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading of the target and offline builds only. The capture was not executed.

The [move-failure packet](../RE-012-i3929-send-slack-alert-move-failure/README.md)
left one row open: "shlex quoting is not modelled". The reconstruction ran
the move through `/bin/sh` only when every word was shlex-unquoted. Any other
path fell back to a direct `mv`. A `cham_dir` that needs quoting is any
`HOME` with a space, `=`, `,`, `~` or non-ASCII text. With such a `cham_dir`,
a failed publication was refused with exit 4. #115 panics with exit 101 and
names the quoted command. This packet closes that row.

## What #115 does

**The renderer is shlex 1.3.0.** The move `0x1502da0` calls the renderer
`0x15b0450` (`0x1502e49`). The renderer calls the collector `0x1541040`
(`0x15b04a0`) and joins the result with one space at `0x150d100` (`0x15b0546`,
separator `0x468cca`). The collector tests each word with `0x150caf0`. It
skips blank words (`je` at `0x15410ca`/`0x154119d`) and passes the rest to the
quoter through slot `0x64e0a60`, at `0x15410dd` for the first word and at
`0x15411b0` for later words. The slot resolves to `0x5c67050`.

That quoter is the registered byte window
`node115-vendored-crates-storage-restore-copy-5c67050` in
[dep-vendored-crates-05](../../byte-windows/dep-vendored-crates-05.json),
labelled "shlex 1.3.0 quote copy argument". It is a published-crate rebuild
of all 1284 bytes of the exact FDE `0x5c67050..0x5c67554`. `check.py` re-hashes
the target bytes against the window's `target_body_sha256`. The body also
shows the shlex 1.3.0 algorithm directly:

- `movabs r8, 0x7fffffea7ffffff` (`0x5c67122`) and
  `movabs r8, 0x7ffe80000000000` (`0x5c6712f`) are the two halves of the
  `unquoted_ok_fast` u128 mask. Their set bits are exactly
  `+-./:@]_`, `0-9`, `A-Z` and `a-z`.
- An empty word gives `''` (`0x5c670b5`). A leading `^` is single-quoted only
  (`0x5c670d8`). The single-quote chunk (`0x5c67237`), the double-quote chunk
  (`0x5c672fb` opens and `0x5c6739f` closes with `"`) and its backslash
  escape (`0x5c6735d`) follow.

The NUL-disallowed `Quoter` is from the
[restore-copy packet](../RE-009-node115-restore-directory-copy/README.md).
Its error vtable at `0x63fa258` writes
`cannot shell-quote string containing nul byte`.

So for the move, the runner `0x1535fd0` gets `mv {q(staged)} {q(tracker)}`.
`q` is shlex 1.3.0 `quote`. A word with no `'`, `^` or `\` is wrapped whole in
single quotes. The `2>&1` test (`0x15360e5`) still comes first, so a word that
contains `2>&1` keeps the text unwrapped. Every `(` or `)` sits inside a quoted
chunk, and the text starts with `mv`, so the `invalid cmd` branch stays
unreachable.

With `HOME="$R/home dir"` and no `mv` on `PATH`, the expected stderr is:

```
<empty line>
thread 'main' (<pid>) panicked at base/src/crit_msg.rs:766:13:
called `Result::unwrap()` on an `Err` value: Shell::wait_inner failed, cmd: (mv '$R/home dir/hl/tmp/fu_write_string_to_file_tmp/<name>' '$R/home dir/hl/file_mod_time_tracker/crit_msg_ignore.json') > /dev/null 2>&1
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
```

## Implementation

| Change | File |
| --- | --- |
| `rendered_text` drops blank words and joins the rest with `shlex::bytes::Quoter::new().join` (shlex 1.3.0, NUL disallowed). It returns `None` only for non-UTF-8 words or a quote error. `rendered_words` is the inverse: it accepts a text only when the renderer reproduces it exactly. | [publish.rs](../../../src/node115-db/src/db_home/publish.rs) |
| node115-db depends on the already vendored `vendor/shlex-1.3.0`. This is the same package `[patch]`ed for bindgen. The hl-node lock gains one edge (`"shlex 1.3.0"` under node115-db) and no package. | [Cargo.toml](../../../src/node115-db/Cargo.toml), [hl-node Cargo.lock](../../../src/hl-node/Cargo.lock) |
| `anyhow_write_error` recognises the runner command by parsing it with `rendered_words`, in either the wrapped or the `2>&1` form. It requires exactly `[mv, staged, tracker]`. | [send_slack_alert.rs](../../../src/hl-node/src/send_slack_alert.rs) |

Tests:

- [tests/shell_runner.rs](../../../src/node115-db/tests/shell_runner.rs), 8 tests:
  - 12 words with their exact shlex 1.3.0 spellings and inverse parses. These
    are single quotes, `"a'b"`, `"a\\b"`, `'^a'`, `a'^b'` and the mixed
    `"a'"'$b'`.
  - 5 foreign spellings refused by the inverse.
  - A quoted base that moves through the shell, fails with the exact quoted
    wait-status text, and moves a `2>&1` destination unwrapped.
  - Std's `Command` stores a NUL argument as `<string-with-nul>`, so the NUL
    error cannot be reached through it.
- Lib test `quoted_runner_texts_are_grounded_only_when_they_reparse`:
  - Quoted texts for `/h o` and `/a=b` are accepted. Their unquoted spellings
    are refused.
  - The unwrapped `2>&1` form is accepted, and its wrapped spelling is refused.
- 2 integration tests in [tests/send_slack_alert.rs](../../../src/hl-node/tests/send_slack_alert.rs):
  - A `HOME` with a space and no `mv` gives the exact stderr above, with the
    child pid, exit 101, the staged `[]` and no tracker.
  - With `mv` available, the same `HOME` publishes both `[]` trackers and exits 0.

Negative control (in [offline.log](offline.log)): the renderer was put back to
the previous unquoted-only rule and the integration test was rebuilt. It then
fails with exit 4 and the old "error text of this step is not mapped" refusal.

## Container refresh

The lock edge changes `src/hl-node/Cargo.lock`, which the
[RR-07 container packet](../RE-012-i3929-rr07-rocksdb-openssl-container/README.md)
pinned. Two new `--no-cache --network=none` Docker trials of this commit were
run, and that packet's acceptance script was run on them. See
[container.md](container.md). The pin of the live lock moves to this packet's
MANIFEST.

## Reproduce

```sh
d=research/work-items/RE-012-i3929-send-slack-alert-shlex-quoting
python3 $d/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
bash $d/cli.sh <reconstructed hl-node>
```

`check.py` authenticates the target, checks the three exact FDEs (renderer,
collector, quoter), 17 instruction anchors, the separator and the quoter slot.
It also checks the byte window's target hash. It then flips one bit at each of
18 positions and one bit inside each mask immediate, and moves the slot. Each
change must be reported exactly once.

## Not claimed

- The quoter body is credited by its existing byte window, not by this packet.
  No byte window or gate changes here.
- The quote error (`0x14cca10`) needs a NUL in a path and stays unreachable.
- Output tags 1 and 2, the lock-order report inside `0x15d3a10` and the Slack
  delivery thread `0x15b80e0` remain open.
