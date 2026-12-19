# RE-012: which long-lived services node #115 starts under tokio_spawn_forever

- Component ID: `node-runtime` (issue #3927, task RE-012). The issue's `mapped` criterion asks for
  service construction to be traced. This packet lists every route into the `tokio_spawn_forever`
  handoff `0x15d6730` and the service name each route passes.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `a9b5a57ccc`. No external or unlicensed source was used.
- Claim status: `verify.py` re-derives every observation below from the pinned ELF: the call
  census, the RELATIVE slots, the slot-reader census, the literal names, the format templates, the
  register paths and 93 instruction witnesses. Role names (`tokio_spawn_forever`, plain spawn) and
  the exit behaviour are cited from [RE-012-worker-completion-115](../RE-012-worker-completion-115/README.md).
- Scope included: all references to `0x15d6730`, the two GOT-slot wrappers `0x15d6310` and
  `0x15d6ef0`, the launch-Once closure `0x15d2fb0`, and the name sources up to a string, a format
  template or a cited packet. Scope excluded: what each service does, which CLI mode reaches each
  site (see the limits), the boxed futures, and the 20-byte value that the listener name formats.
  This packet adds no byte window and changes no gate.

## Result

`0x15d6730(name_ptr, name_len, instrument: bool, task, vtable)` is reached from 24 direct
`call` sites and from no jump or data relocation. Two more wrappers reach it through GOT slots,
and the launch Once reaches it through its closure vtable. Every route passes `instrument = 1`.

| Route | Sites (enclosing FDE) | Name |
| --- | --- | --- |
| literal | `0x2af2f68` (`0x2af0660`) | `consensus state` |
| literal | `0x4780a1b` (`0x4780990`) | `traffic_logger` |
| literal | `0x4783434` (`0x47833c0`) | `lz4_stats` |
| literal | `0x4faf847` (`0x4faf560`) | `consensus rpc store` |
| literal | `0x5a625a2`, `0x5a6264e` (`0x5a62220`) | `gossip rpc status`, `gossip rpc request handler` |
| literal | `0x5a6d11e` (`0x5a6cfb0`) | `node_disabler` |
| literal | `0x5a79410` (`0x5a79380`) | `override fraction updater` |
| literal | `0x5a7b227` (`0x5a7b160`) | `consensus out_recver` |
| literal | `0x5a7cf8c`, `0x5a7d062` (`0x5a7c7d0`) | `external_tx_recver`, `external_tx_forwarder` |
| literal | `0x5a7e471` (`0x5a7e360`) | `node_ip_updater` |
| forwarding wrapper `0x15d6230` | only caller `0x1534f75` | `monitor disk and api_secrets` |
| forwarding wrapper `0x2a90f00` | only caller `0x2cb92d4` (`0x2cb6500`) | `update outcome meta cache` |
| forwarding wrapper `0x2a910c0` | only caller `0x2cbe5b4` (`0x2cbbbe0`) | `consensus state` |
| forwarding wrapper `0x2a911a0` | only caller `0x2cb9751` (`0x2cb6500`) | `node_evm_request_handler` |
| forwarding wrapper `0x2a90fe0` | only caller `0x2cbdd32` (`0x2cbbbe0`) | `listening for incoming connections home_validator={}` |
| future field | `0x2af26a2` (`0x2af0660`) | `listening for incoming connections home_validator={}` |
| in-place format | `0x2ad54c4` (`0x2ad5280`, called from `0x2aed23e`, `0x2cb885e`) | `gossip connection listener` |
| in-place format | `0x2ad583f` (`0x2ad5600`, called from `0x2aecf5d`, `0x2cb857d`) | `validator connection listener` |
| struct wrapper `0x15d6310` (slot `0x64e1748`) | `0x2aedd45`, `0x2aee220` (`0x2aeaef0`) | `update outcome meta cache`, `node_evm_request_handler` |
| launch Once `0x15d2fb0` (vtable `0x6401200`) | `0x15d308b`, `0x15d314b` | `tokio_scheduled_observer_fast`, `tokio_scheduled_observer_slow` |
| optional wrapper `0x15d6ef0` (slot `0x64e1758`) | `0x5a81fa5`, `0x5a82036` (`0x5a81ed0`) | `nv_stream_apply_execution_state`, `nv_stream_forward_client_blocks`, or none |
| optional wrapper `0x15d6ef0` | `0x2e06cba`, `0x2e0703a`, `0x5a7cc6c` | channel forwarders, cited below |

There are 20 distinct fixed names. Two more come from the conditional `nv_stream_*` routes, plus
the channel-forwarder names cited from
[RE-012-node115-scheduled-forwarders](../RE-012-node115-scheduled-forwarders/README.md).

### How each name is derived

- **Literal**: the last writers of `rdi` and `esi` before the call are `lea rdi,[rip+d]` and
  `mov esi,imm`, and `edx` is `mov edx,1`. A backward walk over fall-through and direct jumps of
  the FDE shows that no path from the call back to those writers writes the register or crosses a call.
- **Forwarding wrappers** (the five 224-byte bodies in
  [RE-001-node115-lu-boxed-spawn](../RE-001-node115-lu-boxed-spawn/README.md)): the prologue copies
  `rdi`/`rsi` to `r15`/`r14`. No path rewrites them, and they are moved back right before the
  handoff. Each wrapper has exactly one direct caller, and the name is the literal at that caller.
- **Listener name**: in `0x2cbbbe0`, `alloc::fmt::format` (slot `0x64df6e8`) at `0x2cbd811` formats
  template `0x446f92` (`listening for incoming connections home_validator={}`) with the
  Display at slot `0x64e7490` → `0x581f7a0`. The result String is stored at future `+0x1028..+0x1040`
  (`0x2cbd81f`, `0x2cbd82f`), and `0x2cbdba5`/`0x2cbdbac` pass `+0x1030`/`+0x1038` to `0x2a90fe0`.
  The twin future `0x2af0660` formats the same template at `0x2af213e`, stores the String at the same
  offsets, and loads `r15`/`r12` from `+0x1030`/`+0x1038` (`0x2af24cd`, `0x2af24d4`). Every path to the
  handoff `0x2af26a2` keeps both registers.
- **Connection listeners**: `0x2ad5280` stores role byte 1 at `[rsp+6]` (`0x2ad52a0`), and `0x2ad5600`
  stores 0 (`0x2ad5620`). Each formats template `0x44c92b` (`{} connection listener`) through slot
  `0x64e7310` → `0x5b56320`, which prints `gossip` for 1 and `validator` otherwise.
- **Struct wrapper `0x15d6310`**: it reads name, length, task, vtable and the instrument byte from
  `[rdi]`, `+8`, `+0x10`, `+0x18`, `+0x20`. Both readers build the struct from a `lea` literal, an
  immediate length and byte 1. The two names repeat the `0x2cb6500` wrapper names in its twin `0x2aeaef0`.
- **Launch Once `0x15d2fb0`**: it is slot `0x6401220` of the Once closure vtable `0x6401200`, which
  every named launch passes to `Once::call` with the state word `0x64f03d8`. It formats `{}_{}`
  (template `0x439955`) from the `&str` at `0x6401498` (→ `0x469c28`, length `0x18`,
  `tokio_scheduled_observer`) and `fast` (`0x45a024`) or `slow` (`0x45a174`).
- **Optional wrapper `0x15d6ef0`**: `test rdi,rdi; je 0x15d6f22`. A present name goes to the handoff
  with `edx = 1`. An absent name goes to `0x15ca9e0`, a plain spawn without the completion
  watcher. In `0x5a81ed0`, `cmovne` selects the name only when `bpl` is set
  (`0x5a81f5d`, `0x5a81ffe`). The second route is the tail jump `0x5a82036`.

### What happens when one of them ends (cited)

[RE-012-worker-completion-115](../RE-012-worker-completion-115/README.md) shows how a task launched
through `0x15d6730` ends. It sends `crashing process because tokio_spawn_forever ended, name={name} err={err}`
to the watcher, which waits 20.0 s and then calls `exit(1)`. Under that result, every name above
except the optional routes with no name is a service whose end stops the node with status 1. This
packet does not re-derive that chain.

## Reconstruction status (repository at `a9b5a57ccc`)

`node115-base` models the handoff and watcher (`worker.rs`, `supervision.rs`), the
`tokio_scheduled_observer` prefix and `monitor disk and api_secrets` (`production.rs`). `node-runtime`
names `nv_stream_apply_execution_state` (`peer_sync/execution.rs`) and the channel forwarders (`channel.rs`). `hl-node` starts none of the 20
services under the watcher. This is the gap the issue's "failed service" item refers to.

## Reproduce

```sh
python3 research/work-items/RE-012-i3927-forever-service-census/verify.py          # check
python3 research/work-items/RE-012-i3927-forever-service-census/verify.py --write  # regenerate records.json
```

Python 3.12.3, capstone 5.0.7, numpy 2.3.5, the shared `tools/x86_115.py` image loader (which checks
the SHA-256). The binary is only read. Output is in [offline.log](offline.log).

The verifier rejects five corrupted copies: a name byte, a literal length, a retargeted handoff call,
the listener role byte and the observer suffix. Each produces a finding.

## Limits

- The census covers `e8`/`e9` rel32 references to `0x15d6730`, RELATIVE relocations, and `call`/`jmp`/`mov`
  reads of the two wrapper slots on instruction boundaries of complete FDEs. A computed address or a
  pointer in a non-RELATIVE data word would escape it. No RELATIVE word points at `0x15d6730`.
- The backward path checks follow fall-through and direct jumps only. They do not follow jump-table
  edges. A jump-table entry into a checked range would not be seen.
- Mode attribution is open. `0x2af0660` and `0x2cbbbe0` are the startup futures, whose mode-2 and
  other arms are partitioned in [RE-012-i3927-validator-gossip-fallback](../RE-012-i3927-validator-gossip-fallback/README.md).
  This packet does not place each site in an arm.
- The value that `0x581f7a0` prints in the listener name (future `+0x1108`, 20 bytes) is not identified.

Next question: which of these sites are reached in run-validator and which in run-non-validator.
Apply the arm reachability of the gossip-fallback packet to the sites in `0x2af0660`, `0x2cbbbe0`,
`0x2aeaef0` and `0x2cb6500`.
