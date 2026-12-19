# RE-012: which spawn_forever launches each run mode reaches from the #115 startup futures

- Component ID: `node-runtime` (issue #3927, task RE-012). This answers the open question of
  [RE-012-i3927-forever-service-census](../RE-012-i3927-forever-service-census/README.md) and
  [RE-012-i3927-thread-forever-census](../RE-012-i3927-thread-forever-census/README.md) for the
  two startup futures `0x2af0660` and `0x2cbbbe0`. For each run mode, it lists which launch sites
  and which launch-reaching callees those futures can reach.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `c5f328a21f`. No external or unlicensed source was used.
- Claim status: observation, re-derived by `verify.py` from the pinned ELF. The mode partition of the
  two futures (mode 2 = `run-non-validator`, the other arm = `run-validator`) is reused from
  [RE-012-i3927-validator-gossip-fallback](../RE-012-i3927-validator-gossip-fallback/README.md). Its
  `verify.py` is loaded as a helper, pinned by SHA-256 `c9a23652…f82dc7`.
- Scope included: the six launch sites inside the two futures, and the transitive closure of direct
  calls, direct tail jumps and RELATIVE-slot calls from each arm. Scope excluded: the twin pollers
  `0x2aeaef0`/`0x2cb6500` (entered in both modes, per
  [RE-012-node115-nonvalidator-mode2-startup-route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)),
  indirect calls through registers or vtables, and runtime conditions inside the callees. This packet
  adds no byte window and changes no gate.

## Result

**Inside the futures.** In both startup futures, every launch site is on the validator arm. The mode-2
arm, with its resume states, reaches none of them and calls no launch entry directly.

| Future | Site | Launch | Mode-2 arm (84 / 169 insns) | Validator arm (1,999 / 1,948 insns) |
| --- | --- | --- | --- | --- |
| `0x2af0660` | `0x2af26a2` | Tokio `listening for incoming connections home_validator={}` | no | yes |
| `0x2af0660` | `0x2af2f68` | Tokio `consensus state` | no | yes |
| `0x2af0660` | `0x2af28dd` | thread `in_msg forwarder` (slot `0x64e74b0` → `0x5a79040`) | no | yes |
| `0x2cbbbe0` | `0x2cbdd32` | Tokio listener, through forwarder `0x2a90fe0` | no | yes |
| `0x2cbbbe0` | `0x2cbe5b4` | Tokio `consensus state`, through forwarder `0x2a910c0` | no | yes |
| `0x2cbbbe0` | `0x2cbdf6d` | thread `in_msg forwarder` | no | yes |

**Through callees.** The verifier follows direct calls, direct jumps that leave the function, and
`call`/`jmp [rip+d]` through a RELATIVE slot. Starting from every callee of the two mode-2 arms
(14 roots), the closure has 42,069 functions. It reaches a launch entry over only three edges: `0x5a81ed0`
→ optional-name wrapper `0x15d6ef0` (`0x5a81fa5`, `0x5a82036`), and the wrapper → the Tokio handoff
(`0x15d6f1b`). These are the conditional `nv_stream_apply_execution_state` /
`nv_stream_forward_client_blocks` routes, or a plain spawn when the name is absent. No thread launcher
edge is reached.

The same walk from the two validator arms (76 roots, 59,422 functions) reaches those three edges and 11 more:

| Caller FDE | Site | Entry | Service (from the censuses) |
| --- | --- | --- | --- |
| `0x2a90fe0` | `0x2a91037` | Tokio handoff | listener (forwarder) |
| `0x2a910c0` | `0x2a91117` | Tokio handoff | `consensus state` (forwarder) |
| `0x4faf560` | `0x4faf847` | Tokio handoff | `consensus rpc store` |
| `0x5a79040` | `0x5a79285` | thread launcher | `in_msg forwarder` |
| `0x5a79380` | `0x5a79410` | Tokio handoff | `override fraction updater` |
| `0x5a7b160` | `0x5a7b227` | Tokio handoff | `consensus out_recver` |
| `0x5a7c7d0` | `0x5a7cf8c`, `0x5a7d062` | Tokio handoff | `external_tx_recver`, `external_tx_forwarder` |
| `0x5a7c7d0` | `0x5a7cc6c` | optional wrapper | channel forwarder |
| `0x2e06e40` | `0x2e0703a` | optional wrapper | channel forwarder |
| `0x5a7e360` | `0x5a7e471` | Tokio handoff | `node_ip_updater` |

So, within these edges, the consensus and validator services are reached from the startup futures
only in `run-validator`. Through the futures, `run-non-validator` reaches only the optional
`nv_stream_*` launches. The launches in the twin pollers `0x2aeaef0`/`0x2cb6500` are not in either
closure, because those pollers are the futures' callers, not callees. Neither are `traffic_logger`,
`lz4_stats`, `gossip rpc status/request handler` and `node_disabler`. Their mode is not decided here.

## Reproduce

```sh
python3 research/work-items/RE-012-i3927-spawn-site-modes/verify.py          # check (about 65 s)
python3 research/work-items/RE-012-i3927-spawn-site-modes/verify.py --write  # regenerate records.json
```

Python 3.12.3, capstone 5.0.7. The helper chain loads the ELF, `.rela.dyn` and `.eh_frame` itself and
checks the target digest. The binary is only read. Output is in [offline.log](offline.log).

The verifier rejects three corrupted copies:
- the mode-2 success jump redirected into the validator arm (`0x2cbbdf6`);
- the mode-2 arm's `call 0x2ac2bf0` (`0x2af07a5`) retargeted to the thread launcher;
- the first direct call in that callee (`0x2ac2c0b`) retargeted to the thread launcher, which only the
  transitive walk can see.

## Limits

- **Indirect calls.** Calls through registers, vtables or non-RELATIVE GOT words are counted, not
  followed: 19,870 in the mode-2 closure and 28,352 in the validator closure. A launch reached only
  through a `dyn` call (for example a boxed future's `poll`) would escape. The negative mode-2 result
  holds only for the edges listed above.
- **Over-approximation.** The closures include every callee, including panic and error paths, so they
  over-approximate what runs. A reached edge shows reachability, not that the service starts.
- **Shared jump-table limits.** Arm membership inherits the jump-table limits of the helper packet.
- **Other launch sites.** The launches started from `0x2aeaef0`/`0x2cb6500` are not partitioned by mode
  here. They are the threads `node save visor_abci_state`, `node handle client blocks`, `node artifact
  updater`, the time lock alerters and `node slow abci_state driver`, plus the Tokio struct-wrapper and
  connection-listener routes.

Next question: does `0x2aeaef0` (and its twin `0x2cb6500`) reach its thread and Tokio launches after
the startup future returns in mode 2? Start from the mode-byte copies at `+0x38`/`+0x140` that
[RE-012-node115-nonvalidator-mode2-startup-route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)
tracks, and from the alerter's own `cmp byte [rbx],2` at `0x5a69f02`.
