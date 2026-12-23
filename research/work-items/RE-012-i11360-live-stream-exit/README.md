# RE-012 #11360: when a broken live stream ends the node

- Component ID: `node`, gossip stream (port 4001), task `nv_stream_forward_client_blocks`.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: does a block with another hard fork, or one more than 30,000 rounds ahead, end the #115 process?
- Claim status: [cases.tsv](cases.tsv) comes from interpreting the target bytes. That a panicking task leads to
  `exit(1)` is cited from [worker completion](../RE-012-worker-completion-115/README.md), not derived again.
- Scope: one gap left open by the [dialer packet](../RE-012-i11360-live-stream-dialer/README.md). No #115 process ran.

## Finding

Yes for a non-validator, no for a validator. That packet said "ends the process" without this condition.

1. **The panics.** `0x5a874b9` compares the block's `Hardfork { version, round }` with the node's own and fails the
   assertion at `node/src/nv_stream.rs:237:37`. `0x5a88391` panics with `too many blocks to request` (`:412:17`) when
   the last round to ask for is more than 30,000 above the first. From round 0, a parent of round 30,001 is still
   asked for and 30,002 is not.
2. **The name.** `0x5a81ed0` starts the stream task and the task that applies blocks. Its second argument decides
   whether they get a name. `0x15d6ef0` sends a named task to the watched launcher `0x15d6730`, and one without a name
   to the plain launcher `0x15ca9e0`. When a watched task panics, the watcher logs a warning, waits 20 s and calls
   `exit(1)`.
3. **The argument.** The startup future `0x2af0660` sets it to 1 in mode 2, which is
   [`run-non-validator`](../RE-012-node115-nonvalidator-mode2-startup-route/README.md). The other startup `0x2b41b70`
   sets it to 0. `verify.py` pins the 11 instructions that carry the byte. The twin startup `0x2cbbbe0` does
   [the same](../RE-012-i11360-apply-worker-exit/README.md).

## What the node does now

`hl-node run-non-validator` prints the panic text, then
`WARN tokio_spawn_forever crashing process name=nv_stream_forward_client_blocks:` and a report of the panic, goes on
for 20 s, and exits with status 1. An earlier version printed `Err(RecvError(()))` instead of the report, which was
wrong. See the [correction](../RE-012-i11360-apply-worker-exit/README.md#correction). Before, only the stream stopped. Other subcommands still only stop the stream.

The test `live_stream_exit` starts a process for each of the two panics and sends it one block over a real loopback
stream. Both print the expected lines and exit with status 1 after 20 s.

## What was checked

14 cases: the startup byte in mode 2, both values of the argument, 7 round ranges and 4 hard fork pairs. The two cold
calls give the texts and source positions. 4 byte patches each change a result.

A block that cannot be applied is the subject of the [next packet](../RE-012-i11360-apply-worker-exit/README.md).

## Reproduce

```sh
p=research/work-items/RE-012-i11360-live-stream-exit
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test live_stream_exit
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.
