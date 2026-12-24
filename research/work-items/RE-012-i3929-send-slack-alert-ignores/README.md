# RE-012 #3929: `send-slack-alert` with a non-empty `crit_msg_ignore` tracker

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading of the target and offline builds only. The capture was not executed.

The [send-slack-alert packet](../RE-012-i3929-send-slack-alert/README.md) refused
every `crit_msg_ignore.json` other than `[]`, because the branch after the
matcher `0x1507f10` (through `0x15550f0`) was unmapped. This packet maps that
branch and the tracker error test before the matcher. It then implements the
outcome for a Local chain.

## What #115 does

**Tracker error test.** After the two handler strings, `0x1509eb0` tests the
ignore tracker's error word at state `+0x78`. Zero jumps straight to the
matcher (`0x1509ebe -> 0x1509f5e`). A nonzero word first passes
`(Last load of FileModTimeTracker failed: {})` (`0x443c67`) to the sink again
(`0x1509f58`, slot `0x64e0b18`), while the state lock is still held. Per
[RE-015](../RE-015-alert-tracker-init-115/README.md) and the
[ignore-match notes](../RE-001-node115-critical-message-repeat-throttle/ignore-match/README.md),
a failed read stores the error and the empty fallback `(8, 0)`, and the
initializer goes on to `bug_alert_ack`.

**Matcher.** `0x1509f76` calls slot `0x64e0af8 -> 0x1507f10` with the rules
(`+0x50`/`+0x58`), the time sample and the second handler string. The
[matcher packet](../RE-002-i3929-p01-crit-msg-ignore-check/README.md) gives its
body: any rule with `now < until` whose `required_matches` are all contained.
The flag is saved at `rsp+0xe` (`0x1509f7c`).

**Ignored branch.** Both record paths reload the flag (`0x150a079`,
`0x150a17a`). `0x150a1b8` ORs it with the forced flag, and a set result goes to
`0x150a399`. That code tests the flag (`0x150a39b`) and calls the gate entry
`0x15550f0` again (`0x150a3b2`):

| Entry | Next | Exit |
| --- | --- | --- |
| occupied (tag 2, `0x150a3bc`) | first-gate result `rsp+0xf` (`0x150a3d7`): set resets the timer at `-0x30` (`0x150a8d5`); clear resets `-0x18` and restores the count (`0x150a3e2`) | `0x150a8f1` |
| vacant (`0x150a3bf -> 0x150a7a0`) | new record with 300.0 / 1.0 periods; probe loops `0x150aac0`/`0x150ab21` rejoin; then the same `rsp+0xf` test (`0x150a8ca`) | `0x150a8f1` |

`0x150a8f1` stores `i64::MIN`, so the sink returns without printing or
spawning delivery (sink packet). No ignored path reaches the `_print` sites
`0x150a577`/`0x150a767` or the configured-state tests. A miss on a Local
chain also ends at `0x150a8f1` (previous packet). For the CLI, a decodable rule
list therefore gives the same output whether or not a rule matches.

**Decoding.** Both the initializer (`0x154a535`) and the reload (`0x1549b79`)
read through `read_typed` `0x15039e0`. The tracker path ends in `.json`, so the
text branch applies. The record grammar (map or two-element sequence, unknown
keys skipped, missing and duplicate fields rejected, trailing input rejected)
is in [rule-decode](../RE-001-node115-critical-message-repeat-throttle/rule-decode/README.md)
and [crit-ignore-seq](../RE-002-i3929-p01-crit-ignore-seq/README.md). The
timestamp reader `0x15711c0` binds the 18 items `[0x6405668, 0x6405818)` to
chrono's parser `0x1620be0` (`0x1571285..0x157129b`). Those items match chrono
0.4.38 `NaiveDateTime::from_str`, and `hl-node` already links that vendored crate.

## Implementation

[`send_slack_alert.rs`](../../../src/hl-node/src/send_slack_alert.rs):

| Input (Local) | Before | Now |
| --- | --- | --- |
| `crit_msg_ignore` decodes as `CritMsgIgnores`, any rules | refused | silent, sleep 5 s, exit 0 |
| `crit_msg_ignore` does not decode | refused at once | refused (exit 4) after both trackers load, so a missing `bug_alert_ack` default is still written first |
| `bug_alert_ack` other than `[]` | refused | unchanged (not mapped here) |

`Ignore`/`CritMsgIgnores` use serde derive. `until` is a JSON string parsed by
`NaiveDateTime::from_str`. `CritMsgIgnores::matches` is the `0x1507f10`
predicate. The CLI does not need its result, but it is unit-tested with the
rule-decode controls (strict cutoff, case, empty fragment, disjunction, a
fragment in the `label=` prefix). The decode error texts in [offline.log](offline.log)
match those recorded by the rule-decode oracle, for example
`trailing characters at line 1 column 28`. No dependency or `Cargo.lock` entry
changes. `main.rs` and `lib.rs` are unchanged.

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert-ignores/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
bash research/work-items/RE-012-i3929-send-slack-alert-ignores/cli.sh target/release/hl-node
```

`check.py` authenticates the target, checks 6 FDE starts, 36 instruction
anchors (with branch and call targets), 2 strings and 2 RELATIVE slots, then
flips one byte at each of 60 positions and moves each slot. Each change must
be reported exactly once.

## Not claimed

The nested load-failure report, the timer and count side effects of the ignored
branch (they matter only for later messages in a long-lived process), the
`bug_alert_ack` consumers, the `.rmp` tracker branch, the Slack delivery thread
and the configured chains remain unreconstructed. The ignored-branch record
updates are not modelled, because the CLI sends one message. The time sample
is not taken, because the CLI outcome does not depend on it. No byte
equivalence is claimed, and no progress gate changes.
