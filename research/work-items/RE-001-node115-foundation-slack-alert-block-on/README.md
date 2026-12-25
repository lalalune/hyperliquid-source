# RE-001 · lu::block_on of the Slack alert thread (0x15d6fd0) and the drop glue of its future (0x15d88a0)

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Component: foundation. Claim status: two compiled matches, no gate change.
Nothing is sent anywhere: the node is only read, and the harness is only compiled.

## Result

| FDE | Bytes | What it is | Outside relocation fields |
| --- | ---: | --- | --- |
| `0x15d6fd0` | 5,239 | `lu::block_on(multi, future)`: builds a tokio runtime and blocks on the future | equal |
| `0x15d88a0` | 713 | drop glue of that future, the async block around `slack_alert` | equal |

5,952 bytes, 5,119 raw-equal. Both come from one build of [harness/src](harness/src).

`0x15d6fd0` has two places where the node's linker replaced the load of a thread-local offset by an immediate
(`mov r14, -0x1130`, tokio's `CONTEXT`, and `mov rax, -0x428`, std's current thread). `records.json` names that
relaxation (`gottpoff-ie-le`) and `tools/byte_progress.py` checks it.

## What the code does

- `false` builds a current-thread runtime with all drivers, `true` a multi-thread runtime. Both end in `expect("tokio_run")`.
  The only caller, `0x155fa10`, passes `false`. The `true` path first touches the build arguments of `build_mode`.
- Then it is tokio 1.53.1 `Runtime::block_on` inlined. It reaches the alert future in three ways: `0x158cdc0`
  (`CachedParkThread::block_on` with the alert poll inlined), `0x158f270` (the same loop around a call) and `0x15a6680`
  (the poll as a separate function, called from the current-thread scheduler loop).
- So `0x158cdc0` and `0x15a6680` are not two equal copies of one function. Earlier notes called them two polls.

[verify.py](verify.py) re-derives sizes, callers, callees, strings and the two thread-local offsets ([static.log](static.log)).

## What fixed the source form

[forms.py](forms.py) builds each form and scores both functions ([forms.log](forms.log)).

- **Edition 2024.** With edition 2021 the glue of the future is 695 bytes instead of 713, and `block_on` is inlined.
- **Order in `slack_alert`.** The TLS connector is made first and then moved into a tuple with the HTTP connector. This
  puts a drop flag for the HTTP connector into the future, which `0x15d88a0` tests.
- **Unit boundaries.** `0x15d6fd0` calls small wrappers that the compiler would inline if they shared its unit. rustc
  places an instance by the module of its type and merges the smallest modules. [pads.rs](harness/src/pads.rs) makes
  `core::pin`, `core::future::poll_fn` and `tokio::runtime::park` large, so that each keeps its own unit. Without it
  `0x15d6fd0` has 7,580 bytes.
- **Dependencies without a unit count.** With 4 units for them, `0x15d6fd0` has 5,159 bytes.

## Limits

- The dependencies are built with `codegen-units` unset, which `RE-002` #11391 found for #115. The harness crate itself
  needs a count (6), because it is far smaller than the node's crate: without one, `0x15d6fd0` is split differently and
  does not match. That count and `pads.rs` stand in for the node's other code; they are not findings about its build.
- 21 of 51 sized callees have another size in the harness than in the target, among them tokio's `Builder::build`
  (2,039 against 4,785). Those callees are not claimed. `python3 -B rebuild.py --callees` lists them.
- References to static data are recorded, not resolved. Local names, `job`, `up` and `other_*` are inferences.
- Not matched: `0x15a6680` (8,235 bytes; 8,870 here), `0x158cdc0` (9,378; 10,114 here) and `0x15da930` (406; 476 here).

## Reproduce

Rust 1.95.0, Python 3.12 with Capstone 5, `patch`, offline. Needed in the local cargo registry: the crates of
[harness/Cargo.lock](harness/Cargo.lock). Setup and comparison are those of
`RE-001-node115-foundation-slack-alert-request/rebuild.py`.

```sh
P=research/work-items/RE-001-node115-foundation-slack-alert-block-on
python3 -B $P/verify.py
python3 -B $P/rebuild.py                       # replay the stored bodies and 14 negative controls
python3 -B $P/rebuild.py --build work/sab      # new directory; rebuild and compare with the stored result
python3 -B $P/forms.py work/sab-forms          # new directory; about five minutes
```
