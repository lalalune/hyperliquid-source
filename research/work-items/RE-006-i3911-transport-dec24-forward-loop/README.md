# RE-006 #3911 · In-message forwarder thread, 0x5a35480 (2,760 B)

Owner: `transport` (#3911). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

Follows [RE-012-i3911-b-forward](../RE-012-i3911-b-forward) (near miss) and
[RE-012-i3911-forward-start](../RE-012-i3911-forward-start) (the launcher, 0x5a79040).

## Result

| FDE | Bytes | Raw equal | Bound relocations | Checked constants | Other differences |
|---|---:|---:|---:|---:|---:|
| 0x5a35480..0x5a35f48 | 2760/2760 | 2490 | 73 | 13 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception table agree (`check_unwind` on `--rebuild`). `verify.py` also ties the body to the launcher: 0x5a79276 loads the
vtable 0x64b8df8, whose call slot is this function.

## What the function does

It blocks for the next task, takes one off the pending count, and stops when the channel closes. For a raw outbound message it
clones the shared bytes and offers them to the plain replay link: count up, send, count down again if that link is closed.
Every task is then sent on, with the same counting; a rejected task is dropped.

## What the match depends on

Three facts about the source: `publish` keeps only `is_ok()` of the send result, the closure is written inside
`Box::new(..)`, and the receive wrapper is inlined before link time. The rest is how the compiler split the crates into
codegen units, which depends on code we do not have. Each has a rejected control in [records.json](records.json):

| Changed | Result |
|---|---|
| `publish` keeps the error in an `if let` | 2,772 B |
| closure bound to a name before boxing | 2,764 B |
| receive wrapper not inlined early | receive is a call, not in the body |
| no queue stand-ins in the caller crate | receive is a call, not in the body |
| no oneshot stand-ins in the caller crate | 2,728 B |
| links crate in one unit | 2,489 B |
| links crate in two units | same bytes, other exception table |

## Assumptions and limits

- `caller/fill.rs` and `links_up/fill.rs` are **stand-ins, not node code**. They are other users of the same tokio
  generics (80 queue, 20 oneshot; 40 queue in the links crate) and exist only to place tokio's modules in separate units.
  Their number and types are arbitrary. The node's real partition is not established.
- That these are the original spellings is not proven; other sources may give the same bytes. Names are descriptive.
- The message types are reused from `RE-008-node115-consensus-identity-batch-17`, the launcher from
  `RE-012-i3911-forward-start`. No callee is credited here.
- The source location of the receive wrapper is checked in #115 (`net_utils/src/channel.rs:117:30`); our object names its own file
  and line there. Other source locations agree in line and column, but our build has other tokio paths.
- #115 has several copies of the thread-local destructor and two push functions with one symbol name after hash removal;
  the check binds these by order. Every other symbol has one destination.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-forward-loop/verify.py --self-test --rebuild

From the repository root. Two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry
entries in `Cargo.lock`), plus the source controls; about a minute. Output: [offline.log](offline.log).
