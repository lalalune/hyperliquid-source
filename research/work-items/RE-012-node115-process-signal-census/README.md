# RE-012: node #115 stops without a signal handler

- Component: `node-runtime`, integrated in `src/hl-node`; issue #3929
  (RR-06, RR-07, RR-09, RR-11).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `95060ba07`.
- Question: does #115 shut down gracefully on SIGTERM or SIGINT, and what must
  the reconstruction do to survive a stop? No gate is requested.

## Observation

`sigaction` and `signal` are each imported through one GOT slot. Nine places in
`.text` refer to those slots, and all nine are calls:

| Site | Function | Signal |
| --- | --- | --- |
| `0x5c87366`, `0x5c99bcc` | `signal` | SIGPIPE (13) |
| `0x5c99d1b`, `0x5c99d83` | `sigaction` | SIGSEGV (11) |
| `0x5c99d97`, `0x5c99dfd` | `sigaction` | SIGBUS (7) |
| `0x5ca432f` | `sigaction`, inside the handler installed above | its argument |
| `0x5cdc418`, `0x5cdc6e2` | `sigaction`, inside `signal_hook_registry` registration `0x5cdbf20` | its argument |

Registration is called from two `Once` closures, `0x5cdf460` and `0x5cdf630`.
They read the signal number from the frame of the Tokio entry `0x5cde710`. That
entry has no data pointer and one direct caller, `0x5cee6f9`, which passes 17
(SIGCHLD).

## Inference

#115 installs no handler for SIGTERM or SIGINT, so either one ends it at once
through the default action. There is no handler-driven point at which it could
save state. Its files have to be valid whenever it stops, which fits the
temporary-name-then-move writer in
[RE-009-atomic-write-115](../RE-009-atomic-write-115/README.md).

## Change

The local engine did not meet that requirement:

| Kill point | Before | After |
| --- | --- | --- |
| Saving a height that already exists | Files changed under a live completion marker | The old directory stays until the new one is complete |
| First checkpoint | Next start failed: no complete checkpoint | Starts from genesis |
| After a block, before its checkpoint | Live EVM store stayed ahead of the restored height | Store returns to the checkpoint, as #115 does at `0x44681e0` |

The third row was reproduced before the change (see the log). The first two were
read from the old code; the tests for them cover only the new layout.

`--http-bind` starts a node that serves local state until it is killed or
receives the local `POST /shutdown`. It polls the gossip override through the recovered five-second gate. Live runs
are still refused with exit code 3. The image runs this mode, probes `/health`,
and uses `STOPSIGNAL SIGKILL` because PID 1 ignores an unhandled SIGTERM.

## Reproduce

```sh
python3 research/work-items/RE-012-node115-process-signal-census/verify.py
python3 -m unittest -v tests/test_node115_process_signal_census.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

`tests/checkpoint_kill.rs` sends SIGKILL to a writing process 40 times and
reopens its directory after each. [offline.log](offline.log) has the results
before and after. [container.log](container.log) has the container run. The
build commands are in the [crate README](../../../src/hl-node/README.md).

## Limits

- The census covers references to the two GOT slots, direct calls and RELATIVE
  relocations. A raw `rt_sigaction` system call, `dlsym`, a shared library, or
  an indirect call to a computed address would escape it.
- Signal masks were not traced.
- A kill of the process was tested. Power loss was not, although files and
  directories are synced in order.
- `POST /shutdown`, `--data-dir`, `--http-bind`, the lock file and the checkpoint
  format are local. The offline node has no peers and makes no blocks, so the
  container test ran at height 0.

Next question: which #115 writer produces the periodic ABCI checkpoint, and
does it move a directory or single files?
