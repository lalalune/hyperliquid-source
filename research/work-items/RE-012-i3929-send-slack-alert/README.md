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

## Implementation

[`send_slack_alert.rs`](../../../src/hl-node/src/send_slack_alert.rs) decides one of two outcomes:

| Input | #115 path | Reconstruction |
| --- | --- | --- |
| `--chain Local`, both tracker files regular and `[]` | unconfigured exit `0x150a8f1`, sink return | no output, sleep 5 s, exit 0 |
| `--chain Sandbox/Testnet/Mainnet` | public address lookup in configure, Slack fields | refused before any read, exit 4 |
| a tracker file missing | default written by `0x1504c10` / `0x1504330` (not reconstructed) | refused, nothing written, exit 4 |
| ignore rules, undecodable trackers | `0x15550f0` path or a report while the state lock is held (not mapped) | refused, exit 4 |

Only an empty JSON array is accepted. That is the default value of both
trackers. With no rule, the ignore check `0x1507f10` cannot match. The
handler strings, tracker paths and the 10,000-byte message limit are
unit-tested, even though the Local path never prints them.

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
```

`check.py` authenticates the target and checks 6 FDE starts, the dispatch entry,
41 instruction anchors, 11 strings, the Location and 4 RELATIVE slots. It then
flips one byte at each of 81 positions and moves each slot. Each change must be
reported exactly once. [offline.log](offline.log) holds the actual output, the
release build, both test runs and three CLI runs.

## Not claimed

The address lookup, Slack delivery thread, tracker writers, ignore-rule
evaluation and the lock-held report path are not reconstructed. No byte
equivalence is claimed, and no progress gate changes. The full `hl-node` test
suite passed before the integration test was added. The new unit and
integration tests pass on their own (see the log).
