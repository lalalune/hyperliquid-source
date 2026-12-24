# RE-012 #3929: `send-slack-alert` tracker load failures go through the re-entrant sink branch

- Component: integrated `src/hl-node` executable, `send-slack-alert` (command index 8, case `0x2ae5cb5`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `26be3963455397beb70bdfbf256355a9a7036e64`
- Claim status: observation (instruction anchors, strings, relocations), plus the inferences listed below
- Static reading of the target and offline builds only. The capture was not executed.

The [ignores](../RE-012-i3929-send-slack-alert-ignores/README.md) and
[acks](../RE-012-i3929-send-slack-alert-acks/README.md) packets refused every
tracker file that does not decode. They gave two reasons: the loaders report
through the sink `0x150b310` during state initialization, and the handler
reports a stored ignore error. Neither report path had been mapped. It also
closes the open "lock-held report path" (`lazy mutex: {}`, then
`[error] dropping alert: {} n_occurrences={}`) named in those packets.

## What #115 does

**Holder registration.** The sink reaches `crit_msg_state` through the
worker `0x154bec0` (`0x150b7f9` key `0x64efed0`, `0x150b81c`). The sink has
already run the key's Once (`0x150b73a`, closure `0x15d2ed0`, which sets the
initialized byte `+0x20`, `0x15d2f59`). So the worker takes `0x154bee0`
not-taken and calls `0x15d3a10` (`0x154bf13`). That function pushes a 0x38-byte entry
(the 0x20-byte key from `[r15]`, then the caller Location) onto a thread-local
list (`0x15d3ca7..0x15d3d14`). Only then does the worker lock through
`0x1544990` (`0x154c04f`) and drop the guard afterwards (`0x154c059`). With
`ecx = 1` from the sink (`0x150b817`), the lock-order report at `0x154bf26` is
skipped (`0x154bf20`).

**Under the lock.** The lock holder runs the state initializer `0x150c020`
(both tracker loaders) and then the handler `0x1509b70`. A load failure
calls the sink again from inside, with zeroed options:

| Caller | Message | Site |
| --- | --- | --- |
| ignore loader `0x154a360` | `could not load file, using default value. Error: {}` (`0x43dc01`) in `{}` (`0x43b857`) | `0x154a5f0..0x154a640` |
| ack loader `0x1549e20` | the same template | `0x154a0b0..0x154a100` |
| handler `0x1509b70`, ignore error word `+0x78` set (`0x1509eb0`) | `Last load of FileModTimeTracker failed: {}` (`0x443c67`), error through `0x14c29f0 -> 0x1456ae0` | `0x1509f08..0x1509f58`, before the matcher `0x1509f76` |

Both loaders keep the anyhow error in their tracker word `+0x48`
(`0x154a692`, `0x154a152`). For the ignore tracker that is state `+0x78`,
the word the handler tests.

**The re-entrant sink branch.** With options word 0 zero the sink goes to
`0x150b72c` (`0x150b481`). The key is initialized (`0x150b744`), so it asks
`0x15d3ff0` (`0x150b75b`) whether this thread's list has an entry equal to the
key (`+0x18`, `+0x10`, `+0x8`, then `bcmp` of the bytes, `0x15d4079..0x15d40a5`).
The entry pushed by the outer worker matches. The sink then:

1. calls `_eprint` (slot `0x64df4b8 -> 0x5c9b900`) with `lazy mutex: {}\n`
   (`0x448a8e`), the argument being the lazy name `0x64efec0 -> 0x465b31`,
   14 bytes, `crit_msg_state` (`0x150b764..0x150b788`);
2. jumps to `0x150b848` without locking (`0x150b78e`);
3. builds the site `base/src/crit_msg.rs` (`0x43fea4`, length `0x14`) line
   `0x60` and calls the occurrence counter (slot `0x64e0a90 -> 0x1563d10`,
   reconstructed in `node115-base::occurrences`) with `Instant::now`
   (`0x5c842e0`, `edi = 1`). `None` returns (`0x150b891`). `Some(n)`
   prints `[error] {} n_occurrences={}\n` (`0x448b05`) around
   `dropping alert: {}` (`0x448b64`) through `_eprint` (`0x150b915`).

Nothing is delivered and no lock is taken. The loaders go on with the
`(8, 0)` fallback. The handler then finds no rule in the empty fallback and
ends at `0x150a8f1` (`i64::MIN`), as before. The case sleeps 5 s and exits 0.

**Error text.** Both `read_typed` instances (`0x1503670`, `0x15039e0`) use the
same error closures. Invalid UTF-8 goes to `0x15040b0`, `read_to_string: {}: {}`
(`0x43aa89`), path first, then the `io::Error` Display (`0x64df4b0`). A
serde_json failure goes to `0x15041b0`, `serde_json::from_str: {}: {}`
(`0x434554`). The anyhow Display `0x1457050` (slot `0x64dfc28`) prints that
message. The std text `stream did not contain valid UTF-8` is at `0x62485d`.

**Counts in one run.** The counter starts at one per site and returns only
powers of two:

| Trackers | stderr |
| --- | --- |
| both decode | nothing |
| acks fail | lazy line, drop line `n_occurrences=1` |
| ignores fail | lazy line, loader drop line `=1`, lazy line, handler drop line `=2` |
| both fail | lazy, `=1` (ignore), lazy, `=2` (ack), lazy only (count 3) |

## Inferences

- The thread-local byte `fs:[-0x638]` tested at `0x150b3bb` is clear on the
  case's thread. `check.py` finds its only three stores in `.text`
  (`0x27745a8`, `0x56185f8`, `0x56186d8`). None is inside the 11 FDEs on this
  path. Callees are not followed.
- `0x15d3a10` pushes the entry on the path where no equal entry exists yet.
  The lock-order report inside it (`0x15d3bbf..0x15d3c8e`) needs a non-empty
  list, and this list is empty because the command thread holds no other lazy.
- Configure `0x150ad00` for Local does not touch `crit_msg_state`
  ([configure packet](../RE-001-node115-crit-msg-state-configure/README.md)).
  So the state is first initialized inside the case's sink call, under the
  registered holder.

## Implementation

[`send_slack_alert.rs`](../../../src/hl-node/src/send_slack_alert.rs):
`LAZY_NAME`, `DROP_SITE`, `reentrant_report`, `loader_report`,
`handler_report`, and `read_text`, which builds the two `read_typed` error
messages. `Plan::Silent` now carries the stderr lines. `run` keeps its
signature and uses the shared `node115_base::occurrences::occurrence` counter.
`run_with` takes the counter and the stderr writer as parameters, for tests.

| Local chain | Before | Now |
| --- | --- | --- |
| a tracker does not decode | refused, exit 4, no sleep | the lines above on stderr, sleep 5 s, exit 0, file not rewritten |
| everything else | unchanged | unchanged |

No `Cargo.toml`, `Cargo.lock`, `main.rs` or `lib.rs` change. The send-slack-alert,
ignores and acks packets pin `send_slack_alert.rs` and its test, so their
`MANIFEST.sha256` files are re-pinned. Their READMEs are historical and stay
unchanged.

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-send-slack-alert-reentrant/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_slack_alert
CARGO_HOME=$(mktemp -d) cargo +1.95.0 build --release --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
bash research/work-items/RE-012-i3929-send-slack-alert-reentrant/cli.sh target/release/hl-node
```

Set `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0` for the test build.
`check.py` (capstone 5.0.7) authenticates the target and decodes 71 anchor
instructions, resolving RIP-relative operands to absolute addresses. It
checks 12 strings, 6 relocation slots and 15 exact FDE starts, and runs the
thread-local store scan. It flips one byte in each anchor and in each string,
and moves each slot. Every change must be reported exactly once. A planted
`mov byte ptr fs:[rax], 1` at `0x150b3bb` must be found by the scan.
[offline.log](offline.log) holds the checker output, the cargo runs, the
release binary hash and the CLI runs.

## Not claimed

The `.rmp` tracker branch, the configured chains (public address lookup and
Slack delivery thread `0x15b80e0`), the lock-order report inside `0x15d3a10`,
the writers' non-empty serializers and the default-write unwrap panic remain
unreconstructed. Callees of the path bodies are not scanned. No byte
equivalence is claimed, and no progress gate changes.
