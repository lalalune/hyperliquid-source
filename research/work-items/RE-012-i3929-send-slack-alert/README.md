# RE-012 #3929: `send-slack-alert` through the #115 critical-message sink

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading of the target and offline builds only. The capture was not executed.

`send-slack-alert` was the last argument-only `src/hl-node` subcommand. The
[change-validator-profile packet](../RE-012-i3929-change-validator-profile/README.md)
left it open because the sink `0x150b310` was unmapped. This packet maps the
sink path that the command takes and implements the part that is established.

## What #115 does

**Before dispatch.** The executor `0x2ae41e0` calls crit-msg configure through slot
`0x64e0b38 -> 0x150ad00` for every command (`0x2ae4580`). It passes the parsed
chain byte (`+0xa0`, `0x2ae44c8`) and the role `"hl-node"` (`0x605ccd`, length 7).
The [configure packet](../RE-001-node115-crit-msg-state-configure/README.md)
establishes the rest. Local writes nothing. Sandbox, Testnet and Mainnet run the
address lookup `0x1562670` (`hostname -I`, `ifconfig.me`, `api.ipify.org`,
`icanhazip.com`), format the label `{role} chain={chain} ips=[..]` and set state `+0x190`.

**The case** (`0x2ae5cb5`, dispatch index 8 of `0x60411c`). It zeroes a
24-byte options value and passes
`LimitedDisplay(format_args!("testing alert: {msg}"))` to the sink through slot `0x64e0b18`.
That is template `0x44e6fa` inside the `{}` template `0x43b857` with adapter `0x2600610`,
at Location `node/src/hl_node.rs:242:13` (`0x6447d40`). The case then polls
`sleep(5.0 s)` (`0x2ae5d67`, `0x2a90a50`) and completes.

**The sink** `0x150b310`. The option bytes +0x10..+0x15 are zero, so the flag
gates at `0x150b37e..0x150b421` fall through without the BUG prefix. Options
word 0 is zero, so `0x150b481` skips the count threshold and goes to the worker
block at `0x150b72c`. A thread-local byte tested at `0x150b3bb` can also return
early. It is assumed clear on the command's thread, which is an inference and
not mapped here. The lock worker `0x154bec0` (`0x150b81c`) reaches the
repeat handler `0x1509b70`. A result word of `i64::MIN` returns at `0x150b82f`
with nothing printed. `i64::MIN + 1` prints
`[error] dropping alert: {msg} n_occurrences={n}` on stderr (`0x448b05`,
`0x448b64`, `_eprint`). Any other result spawns a delivery thread (`0x15b80e0`).

**The handler** `0x1509b70`. It builds `"{}label={}: {}"` (`0x4399ba`), with an
empty first argument (`0x1509dca`), the state label and the message. It then
builds `"{}{} {}"` (`0x431560`): an empty literal, the date/time and the first
string. Ignore rules are matched against that second string. A first message
passes the 300-second gate. If no rule matches and `+0x191` is clear, a state
with `+0x190` clear goes `0x150a41d -> 0x150a8de -> 0x150a8f1`. That path
stores `i64::MIN` and does not reach either `_print` site. Those sites are the
configured line `0x43aaa0` / `0x440e4f`,
`{time} ERROR >>> {program} @@ Alerting if slack configured: {first} {}`,
and the second-gate line `0x4399c8` / `0x44d458`.

**The state defaults** (`0x150c020`). The constructor loads the `crit_msg_ignore`
tracker (`0x154a360`) and then the `bug_alert_ack` tracker (`0x1549e20`). Each
path is `{cham_dir}/file_mod_time_tracker/{name}.json` (`0x43ec01`). The label is
`N/A (non-production)` (`0x465b7c`), and `+0x190`/`+0x191` are cleared (`0x150c0fc`).

**The default writers** `0x1504c10` (`CritMsgIgnores`) and `0x1504330`
(`BugAlertAcks`). Each tracker constructor tests the path with the
regular-file test (slot `0x64e0950 -> 0x1500d20`; `0x154a400`, `0x1549ec0`).
When the path is not a regular file it calls its writer with the empty default
(`0x154a47d`, `0x1549f3d`; `rsi`/`rdx` path, `rcx` the caller Location). A
nonzero result goes to the unwrap at `0x154a252`/`0x1549f45`. The two writer
FDEs are the same code with different names and serializers:

| Step | `0x1504330` | `0x1504c10` |
| --- | --- | --- |
| 9-byte `/dev/null` (`movabs 0x6c756e2f7665642f`, `xor 0x6c`) returns 0 without writing | `0x150435d` | `0x1504c3d` |
| `Path::extension` (slot `0x64e0938 -> 0x5cab560` with the inlined `..` test and last-dot split), compared with `rmp` (`0x4659e5`, length 3) by `0x159fca0` | `0x15044b4` | `0x1504d94` |
| `rmp`: MessagePack serializer with the newtype name (`0x4659cb`, 12 / `0x4659d7`, 14) | `0x159a170` | `0x1599dc0` |
| otherwise: 0x80-byte buffer and pretty JSON with the 2-byte indent `0x465863` | `0x159b130` | `0x159acd0` |
| serializer errors | `0x1505980` (JSON), `0x15058c0` (MessagePack) | same |
| inlined `ensure_dirs` (mode `0x1ff`, recursive, slot `0x64e0940`; error `0x1500b90`) | `0x1504660` | `0x1504f40` |
| `write_bytes_to_file(bytes, path, Location)` (slot `0x64e09e8 -> 0x15024a0`) | `0x15046a6` | `0x1504f86` |

For the empty default, the pretty JSON output is `[]` with no newline and the
MessagePack output is `0x90`, whatever the value type. The tracker paths end in
`.json`, so the CLI always writes `[]`. `0x15024a0` is reconstructed in
`node115-db::db_home::publish::Staging` (RE-009-atomic-write-115 and the
restore-publication packets). It stages the file below
`{cham_dir}/tmp/fu_write_string_to_file_tmp/` and publishes it with `mv`.
The loader does not reread the file, so the tracker holds the default.

## Implementation

[`send_slack_alert.rs`](../../../src/hl-node/src/send_slack_alert.rs) decides one of two outcomes:

| Input | #115 path | Reconstruction |
| --- | --- | --- |
| `--chain Local`, both tracker files regular and `[]` | unconfigured exit `0x150a8f1`, sink return | no output, sleep 5 s, exit 0 |
| `--chain Sandbox/Testnet/Mainnet` | public address lookup in configure, Slack fields | refused before any read, exit 4 |
| `--chain Local`, a tracker path not a regular file (missing, or a directory) | default written by `0x1504c10` / `0x1504330` through `0x15024a0`, then as above | `[]` published in initializer order through `Staging`, then silent, exit 0 |
| writing a default fails | unwrap panic at `crit_msg.rs:766/767` | refused, exit 4 |
| ignore rules, undecodable trackers | `0x15550f0` path or a report while the state lock is held (not mapped) | refused, exit 4 |

Update: [RE-012-i3929-send-slack-alert-ignores](../RE-012-i3929-send-slack-alert-ignores/README.md)
maps the `0x15550f0` branch. A decodable ignore list is now silent, and only
undecodable trackers are refused. [offline.log](offline.log) records the code as
it was before that change. The manifest pins the current handler and test.

Update: [RE-012-i3929-send-slack-alert-default-write-panic](../RE-012-i3929-send-slack-alert-default-write-panic/README.md)
maps the failed-write row. The writer prepares the tracker directory before staging, and
the grounded anyhow errors panic at `crit_msg.rs:766:13`/`767:13` with exit 101.

Only an empty JSON array is accepted. That is the default value of both
trackers. With no rule, the ignore check `0x1507f10` cannot match. The
handler strings, tracker paths and the 10,000-byte message limit are
unit-tested, even though the Local path never prints them.

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
bash research/work-items/RE-012-i3929-send-slack-alert/cli.sh work/target/release/hl-node
```

`check.py` authenticates the target and checks 10 FDE starts, the dispatch entry,
82 instruction anchors, 13 strings, the Location and 8 RELATIVE slots. It then
flips one byte at each of 148 positions and moves each slot. Each change must be
reported exactly once. [offline.log](offline.log) holds the actual output, the
release build, the test runs and the [cli.sh](cli.sh) runs: default trackers,
Mainnet, a fresh HOME (both files become `[]`, then a second silent run) and an
unwritable `cham_dir`. In the last run the staged file is kept at the `/tmp`
fallback of `0x1502f90`, and `cli.sh` removes it.

## What the manifest binds

[MANIFEST.sha256](MANIFEST.sha256) binds this packet's files, the handler
`src/hl-node/src/send_slack_alert.rs` and `src/hl-node/tests/send_slack_alert.rs`.
`check.py` binds the target digest and reads no source file.

`src/hl-node/src/main.rs` and `src/hl-node/src/lib.rs` are not bound. Almost
every `hl-node` change edits them, so a digest of the whole file went stale for
reasons that have nothing to do with this command. The dispatch arm in `main.rs`
is covered by behaviour instead: the bound test runs the `hl-node` binary and
checks exit codes 0, 4 and 101, the output, the published tracker files and the
five-second wait.
Control: exiting 1 instead of 101, or leaving out `ensure_dirs`, in the arm
fails that test.
A changed arm that keeps this behaviour is not reported by the manifest.

## Not claimed

The address lookup, the Slack delivery thread, ignore-rule evaluation, the
lock-held report path and the unwrap panic after a failed default write are not
reconstructed. The writers are reconstructed for the empty default only. Their
serializers for non-empty values (`0x1599dc0`, `0x159a170`, `0x159acd0`,
`0x159b130`) are not mapped. The node runs `mv` through `/bin/sh -c`, and the
reconstruction runs it directly. No byte
equivalence is claimed, and no progress gate changes. All 343 `hl-node` lib tests
and the 5 integration tests in `tests/send_slack_alert.rs` pass. The other
integration test targets were not rerun for this change.
