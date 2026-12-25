# RE-009 #3910 · Shell runner 0x1535fd0 output tags 1 and 2

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The target was not executed.

## Question

[RE-012-i3929-send-slack-alert-move-failure](../RE-012-i3929-send-slack-alert-move-failure/README.md)
mapped the runner with output tag 0 and left "Output tags 1 and 2 (`0x466ac0`,
the `0x64f01d8` Once)" open.
[RE-009-node115-restore-directory-copy](../RE-009-node115-restore-directory-copy/README.md)
saw the 0x466ac0 template, but its fixture "neither runs the shell nor models
process errors, lazy mode initialization or name generation". So the questions
are: what text do tags 1 and 2 build, what does the Once do, and how do tags 1
and 2 differ?

## Observations (all checked by [check.py](check.py))

- The tag byte is read at `0x1535fe9` (`[rdi+0x18]`, kept in `bpl`). The name
  (`0x1535ff8`), the `shell_rs_out/{}` path (0x1502f90 at `0x153604c`) and the
  parent check (0x15020f0 at `0x1536072`) all come before the tag is used. So
  every tag prepares an output path.
- The `2>&1` test (`0x15360e5`) and the `(`/`)` refusals (`0x1536100`,
  `0x153610a`) also run before the tag test at `0x153611b`. A hit on either
  behaves the same for every tag.
- A nonzero tag formats template `0x466ac0` (at `0x1536147`), whose bytes are
  `\x01(` `\xc0\x04) > ` `\xc0\x0c 2>&1 && rm ` `\xc8\x01` `\x00`. Compare
  `0x44e478` (`\x01(` `\xc0\x12) > /dev/null 2>&1` `\x00`): `\xc0` is the next
  argument and is followed by the next literal's length. The `\xc8 01` record
  appears only here. The call passes two arguments, the input String through
  `0x1500960` and the output path `r15` through `0x1531e10`, so it is read as
  explicit argument 1. The text is therefore
  `({cmd}) > {out} 2>&1 && rm {out}`. `0x1531e10` passes the String bytes to
  str Display (`0x64df720`), so `{out}` is not shell-quoted.
- When the tag is 2 (`cmp bpl, 2` at `0x1536208`), the runner checks the Once
  state `0x64f01d8`. If it is nonzero (not complete), it calls `Once::call`
  (`0x64df9f0`) with the cell `0x64f01c0`, closure vtable `0x63fe250` and
  ignore-poison 1. Then it returns to `Command::new("/bin/sh")` at
  `0x153621c`. This happens after the two-entry argument array is built and
  `-c` is stored, and before the spawn. Nothing reads the cell's value here.
- The cell `0x64f01c0` holds a RELATIVE pointer to `0x1568de0` before
  initialisation. The closure's `call_once` (`0x63fe270` → `0x155fd80`) calls
  that pointer (`call [rbx]`) and stores the String in its place. That
  initializer is the base `build_mode` argument summary of
  [RE-015-node115-base-build-mode-arguments](../RE-015-node115-base-build-mode-arguments/README.md)
  and [RE-005-node115-build-mode-arg-selection](../RE-005-node115-build-mode-arg-selection/README.md).
  The accessor `0x1560a40` tests the same Once state and returns the String at
  `0x64f01c8`.
- Tags at the call sites: the move 0x1502da0 stores 0 (`0x1502e81`). The
  directory copy 0x15028f0 stores 2 (`0x1502a75`). The LZ4 preflight stores 2
  at `0x1506280`, then overwrites it with 0 when its flag byte `rsp+0x5c` is
  set (`0x15062a8..0x15062af`), and calls the runner at `0x15062bf`. The other
  four calls through slot `0x64e0a20` (`0x156199d`, `0x1561a99`, `0x2b1d643`,
  `0x38c4a1a`) do not store the tag next to the call, so they are not
  classified here.

## Inferred semantics

Tags 1 and 2 keep the command's stdout and stderr in
`{base}/tmp/shell_rs_out/{name}` (or its `/tmp/` fallback) and remove the file
only if the command succeeds. A failure leaves the output behind and returns
the same three error texts as tag 0, naming the wrapped text. The only
difference between tags 1 and 2 is the forced `build_mode` initialisation.
Nothing in the binary shows that tag 1 is ever stored, so we do not claim that
any caller uses it.

## Reconstruction

[publish.rs](../../../src/node115-db/src/db_home/publish.rs) gains
`OutputTag`, `capture_wrapped`, `run_with_output` and `Staging::run_tagged`.
`run_tagged` draws a name, prepares the output path and parent, and runs the
command with the tag. Tag 2 calls `OwnedDbDir::initialize_build_mode` after
wrapping and before the spawn. `run_discarding` keeps its behaviour, and its
spawn/wait is now shared. No existing caller is rewired. The restore copy still
takes the caller's `copy_tree` callback. Wiring the restore copy to
`run_tagged(.., CaptureForcingBuildMode)` is the next step.

[tests/shell_runner_capture.rs](../../../src/node115-db/tests/shell_runner_capture.rs)
has 7 tests:
- the exact template, with an unquoted path containing a space;
- the `2>&1` and parenthesis branches being independent of the tag;
- a successful command removing the output, for tags 1 and 2;
- a failing command keeping `out\nerr\n`, with the exact
  `Shell::wait_inner failed` text;
- tag 0 preparing an empty `shell_rs_out` directory;
- only tag 2 calling `build_mode`, before the output exists;
- an output-parent failure returning `ensure_dirs …/tmp/shell_rs_out: …`
  before any command runs.

## Evidence

Change types: non-ui

[offline.log](offline.log) is the actual output:
- the target digest and `check.py`: 44 instruction anchors, 5 data records,
  7 RELATIVE slots, and the exact FDEs `0x1535fd0..0x153661e` and
  `0x1568de0..0x156971c`. There are 49 one-bit controls and 7 moved-slot
  controls, each reported exactly once.
- node115-db `shell_runner_capture` (7), `shell_runner` (8),
  `file_publication` (12), `restore` (14) and `restore_publication` (5), all
  passing under an empty `CARGO_HOME`, `--offline --locked`, rustc 1.95.0.
- three source mutants (no `&& rm`, forcing for tag 1, quoting the path). Each
  fails the new suite with exit 101.

Also run but not logged here: hl-node `--test send_slack_alert` (11 passed),
`--lib send_slack_alert` (22 passed), and the `check.py` of the move-failure
and shlex-quoting packets. They pass and pin the edited publish.rs.

```sh
d=research/work-items/RE-009-i3910-shell-runner-capture-tags
python3 $d/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml \
  --test shell_runner_capture --test shell_runner --test file_publication --test restore --test restore_publication
```

## Not claimed

- No byte match and no gate or progress change.
- Callers other than the three listed are not classified. The meaning of the
  LZ4 preflight's flag is not decoded.
- `rendered_text` falling back to `execute` for non-UTF-8 or NUL words is
  unchanged. #115 fails with the quote error instead.
- Pre-existing and unrelated: `RE-009-node115-restore-publication-staging`'s
  `mutations.py` (M8 expects one `status.success()`) and `checker_controls.py`
  (IndexError) already fail on the unchanged base `a5d8a1bdbe`.
