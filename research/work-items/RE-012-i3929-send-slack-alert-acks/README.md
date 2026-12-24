# RE-012 #3929: `send-slack-alert` with a non-empty `bug_alert_ack` tracker

- Component: integrated `src/hl-node` executable, `send-slack-alert` (command index 8, case `0x2ae5cb5`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `5a1d994d919e024263545d9ddab598c6665c1b87`
- Claim status: observation (byte anchors and an operand scan), plus one stated inference below
- Static reading of the target and offline builds only. The capture was not executed.

The [send-slack-alert](../RE-012-i3929-send-slack-alert/README.md) and
[ignores](../RE-012-i3929-send-slack-alert-ignores/README.md) packets refused
every `bug_alert_ack.json` other than `[]`. This packet maps how the
acknowledgement tracker is loaded and checks whether the Local path reads it.

## What #115 does

**Placement.** The state default `0x150c020` calls the `crit_msg_ignore`
loader `0x154a360` (`0x150c035`), then the `bug_alert_ack` loader `0x1549e20`
(`0x150c046`). It copies the 0x60-byte ack tracker to state `+0x90..+0xf0`
with six `movups` (`0x150c0c2..0x150c0f5`). The ignore tracker occupies
`+0x30..+0x90`, which matches its rules at `+0x50/+0x58` and error word `+0x78`.

**Loader `0x1549e20`.** It formats the path from the promoted name `0x63fbf70`.
A path that is not a regular file gets the default writer `0x1504330`
(`0x1549f3d`). Otherwise it queries the file through slot `0x64e0a10` and
reads it with `read_typed` `0x1503670` (`0x1549ff5`). For `.json` that is the
text branch `0x150388b -> 0x1574d70 -> 0x1595f40`, the 40-byte `BugAlertAck`
array reader ([elf-ack-sequence](../RE-002-i3929-elf-ack-sequence/README.md)).
The binary branch passes `BugAlertAcks` (`0x150392d`, `0x4659cb`).

- Ok (`0x154a00a` jno to `0x154a021`, then `0x154a06e -> 0x154a16b`): the list is
  stored, the error word `+0x48` is cleared (`0x154a1a6`) and the loader
  returns. Nothing is reported.
- Err (overflow on `neg`, `0x154a00c -> 0x154a077`): the loader keeps the
  `(8, 0)` fallback. It sends `could not load file, using default value.
  Error: {}` (`0x43dc01`) through slot `0x64e0b18`, which is the sink
  `0x150b310` (`0x154a100`).

**Record grammar.** `BugAlertAck { code_location: String, last_seen_before }`
comes from [ack-record](../RE-012-date-time-display-115/ack-record/README.md):
name `0x465b03`, visitor `0x151b190`, both map and sequence forms, unknown keys
skipped, missing or duplicate fields rejected. The time goes through the same
timestamp reader `0x15961f0 -> 0x15711c0` that `Ignore.until` uses.

**No reader on the Local path.** The lock holder `0x1544990` sets
`r12 = object + 0x50` (`0x15449be`), runs the initializer through `*object`
(`0x15449cf`) when the value is None, and passes `r12` to the handler
(`0x1544a50`, `0x1544a59`). `check.py` decodes all four bodies on the path to
the end of their FDEs with capstone: the lock holder, the handler `0x1509b70`,
the sink `0x150b310` and the worker `0x154bec0`. None of them has a memory
operand with a displacement in `0x90..0xef` off a base other than `rsp` or `rip`.
In the same scan the state default `0x150c020` (positive control) shows exactly
its six ack stores.

Inference: the scan does not follow callees. The handler hands only three
state-derived pointers to other code: `+0x140` to the gate entry `0x15550f0`,
`+0x30` to the ignore reload `0x1549950`, and the base, as the label argument,
to the String Display `0x15ebba0`. None of these is the ack tracker, so
the decoded acknowledgements do not change the Local outcome. It stays
`i64::MIN` at `0x150a8f1`, with no output.

## Implementation

[`send_slack_alert.rs`](../../../src/hl-node/src/send_slack_alert.rs) adds
`BugAlertAck`, `BugAlertAcks` and `decode_acks` (serde derive, UTF-8 then
serde_json `from_str`, `last_seen_before` through the existing `until` reader).

| `bug_alert_ack.json` (Local chain) | Before | Now |
| --- | --- | --- |
| `[]` or missing | silent, sleep 5 s, exit 0 | unchanged |
| decodes as `BugAlertAcks`, any records | refused (exit 4) | silent, sleep 5 s, exit 0, file not rewritten |
| does not decode | refused (exit 4) | refused (exit 4). The load-failure report through the sink is not reconstructed |

No dependency, `Cargo.toml`, `Cargo.lock`, `main.rs` or `lib.rs` change.
The [ignores packet](../RE-012-i3929-send-slack-alert-ignores/MANIFEST.sha256)
pins both edited files and is re-pinned. Its README is a historical
record and is left unchanged.

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert-acks/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
bash research/work-items/RE-012-i3929-send-slack-alert-acks/cli.sh target/release/hl-node
```

Set `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0` for the test build.
`check.py` (capstone 5.0.7) authenticates the target and checks 10 exact FDE
starts, 19 instruction anchors with their branch and call targets, 3 strings
and the sink slot. It flips one byte at each of 35 positions and moves the slot.
Each change must be reported exactly once. A load of `[rbx+0x98]` planted in
the handler must be found by the scan. [offline.log](offline.log) holds the
checker output, both cargo test runs (14 unit tests, 7 process tests), the
release binary hash and the CLI runs.

## Not claimed

The load-failure report (`0x43dc01` through the sink while the state is
initialized), the consumers of acknowledgements elsewhere in the node, the
`.rmp` branch, the lock-held report path, the Slack delivery thread
`0x15b80e0` and the configured chains remain unreconstructed. Callees are not
scanned. No byte equivalence is claimed, and no progress gate changes.
