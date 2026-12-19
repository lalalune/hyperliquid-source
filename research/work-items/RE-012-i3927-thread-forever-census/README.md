# RE-012: which long-lived threads node #115 starts under thread_spawn_forever

- Component ID: `node-runtime` (issue #3927, task RE-012). The issue's `mapped` criterion asks for
  service construction to be traced. This packet lists every route into the `thread_spawn_forever`
  launcher `0x15d63c0`, the thread name each route passes and the boxed closure it runs. It
  complements [RE-012-i3927-forever-service-census](../RE-012-i3927-forever-service-census/README.md),
  which does the same for the Tokio handoff `0x15d6730`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `c5f328a21f`. No external or unlicensed source was used.
- Claim status: `verify.py` re-derives every observation below from the pinned ELF: the launcher's
  references, the two callers of the watcher, the eight slot readers, each name and vtable, the six
  vtables, the parents of the launch functions, the alerter name format and 11 backward register-writer
  sets. The launcher's role and the exit behaviour are cited from
  [RE-001-node115-foundation-supervision](../RE-001-node115-foundation-supervision/README.md) and
  [RE-012-worker-completion-115](../RE-012-worker-completion-115/README.md).
- Scope included: all references to `0x15d63c0` and to the watcher `0x15d60b0`, the name and closure vtable
  at each launch, the vtable words, and one level of callers of each launch function. Scope excluded:
  what each thread body does, which CLI mode reaches each site, and the conditions inside `0x5a69e60`
  that skip the alerters. This packet adds no byte window and changes no gate.

## Result

The launcher `0x15d63c0` (complete FDE `[0x15d63c0, 0x15d6729)`) has no `e8`/`e9` reference. One RELATIVE
word holds it, the GOT slot `0x64e1750`, and the slot has eight readers, all `call qword ptr [rip+d]`.
The watcher `0x15d60b0` has exactly two callers, `0x15d65bc` in this launcher and `0x15d6c21` in the Tokio
handoff `0x15d6730`, and no RELATIVE reference. So these eight sites and the 24 handoff sites of the Tokio
census are the only launches whose end reaches the watcher's `exit(1)`, within the limits below.

| Site | Launch function | Name | Closure vtable | Size | Thread body (`call_once`) |
| --- | --- | --- | --- | --- | --- |
| `0x2aed348` | `0x2aeaef0` | `node save visor_abci_state` | `0x64b8b18` | 8 | `0x5a39630` |
| `0x2cb8968` | `0x2cb6500` | `node save visor_abci_state` | `0x64b8b18` | 8 | `0x5a39630` |
| `0x2aee360` | `0x2aeaef0` | `node handle client blocks` | `0x64471a0` | 0x718 | `0x2a92960` |
| `0x2cb9890` | `0x2cb6500` | `node handle client blocks` | `0x64471a0` | 0x718 | `0x2a92960` |
| `0x4ec76c3` | `0x4ec71b0` | `node artifact updater` | `0x649dc38` | 0x18 | `0x4e4cbb0` |
| `0x5a6a45d` | `0x5a69e60` | `hl-visor time lock alerter`, `publisher-visor time lock alerter` | `0x64b87e0` | 0x18 | `0x5a35f50` |
| `0x5a6ce67` | `0x5a6cbc0` | `node slow abci_state driver` | `0x64b8a00` | 0xb8 | `0x5a34440` |
| `0x5a79285` | `0x5a79040` | `in_msg forwarder` | `0x64b8df8` | 0x98 | `0x5a35480` |

There are five distinct literal names plus the two alerter names, seven thread names in all (the
verifier's "distinct names 6" counts the alerter pattern once). Every vtable has alignment 8. The
alerter capture has drop slot 0, so it owns nothing that needs drop glue. The two `node handle client
blocks` sites use separate copies of the same string (`0x605bc9`, `0x60f021`).

The launch functions without a direct caller are each held by one RELATIVE slot that is read once in
each twin startup future:

| Launch function | Slot | Readers |
| --- | --- | --- |
| `0x4ec71b0` | `0x64e7418` | `0x2aebdc7` (`0x2aeaef0`), `0x2cb73e7` (`0x2cb6500`) |
| `0x5a69e60` | `0x64e7420` | `0x2aebe8a` (`0x2aeaef0`), `0x2cb74aa` (`0x2cb6500`) |
| `0x5a6cbc0` | `0x64e7458` | `0x2aed2f5` (`0x2aeaef0`), `0x2cb8915` (`0x2cb6500`) |
| `0x5a79040` | `0x64e74b0` | `0x2af28dd` (`0x2af0660`), `0x2cbdf6d` (`0x2cbbbe0`) |

`0x2aeaef0` is called from `0x2ae4627` and `0x2ae548c`; `0x2cb6500` from `0x2cde6f4` and `0x2cdf58b`.

### How each name is derived

- **Literal** (seven sites): on every backward path from the call (fall-through and direct jumps of the
  FDE), the first writer of `rdi` is `lea rdi,[rip+d]`, of `esi` is `mov esi,imm` and of `rcx` is
  `lea rcx,[rip+d]`, with no call in between. The name is the `esi` bytes at the `lea` target; the
  vtable is the `rcx` target.
- **Alerter** (`0x5a6a45d`): `rdi`/`rsi` come from `mov rdi,r15; mov rsi,r13`, loaded at
  `0x5a6a410`/`0x5a6a415` from `[rsp+0x20]`/`[rsp+0x28]`, the pointer and length of the String at
  `rsp+0x18`. That String is written by `alloc::fmt::format` (slot `0x64df6e8`) at `0x5a6a40a`, whose
  output pointer is `rdi = r15 = rbx`. The writer sets show `rbx` is only ever `mov rbx,rbp` at
  `0x5a6a1be`, and `rbp` there is `lea rbp,[rsp+0x18]` (`0x5a69ed1`) or the loop's `mov rbp,rbx`
  (`0x5a6a46b`). The template at `0x44428e` is `{} time lock alerter`, with one argument, the byte at
  `rsp+7` and the Display `0x5aab090` (slot `0x64ebfc0`). That Display prints `publisher-visor` (15 bytes at
  `0x93c4d3`) for 1 and `hl-visor` (8 bytes at `0x4598b0`) otherwise.
- **Alerter order**: the byte at `rsp+7` is `al` stored at `0x5a69f4f`. The first entry clears `eax` and
  `r14d` (`0x5a69f30`, `0x5a69f33`); after a launch the loop jumps to `0x5a69f40`, which sets `al = 1`,
  and `test r14b,1; mov r14b,1; jne` leaves on the second pass. So at most two alerters start, `hl-visor`
  first, then `publisher-visor`. The byte is also copied into the capture at `+0x11` (`0x5a6a449`).

### What happens when one of them ends (cited)

[RE-001-node115-foundation-supervision](../RE-001-node115-foundation-supervision/README.md) and
[RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md) show that the launcher names the
OS thread (prefixed with the parent thread name when there is one), spawns a monitor that checks the join
handle every 1.0 s, and sends `crashing because thread_spawn_forever ended` on return or
`crashing because thread_spawn_forever ended with error, err={payload}` on panic. The watcher then warns
`thread_spawn_forever crashing process name={name}:\n{result:?}`, waits 20.0 s and calls `exit(1)`. So the
end of any of these threads, whether it returns or panics, stops the node with status 1.

## Reconstruction status (repository at `c5f328a21f`)

`node115-base::supervision::spawn_thread` models the launcher, monitor and watcher. `node-runtime`
formats `{target} time lock alerter` in `time_lock.rs` with the same two names and order, and names
`node handle client blocks` in `peer_sync/replay.rs`. `hl-node` launches none of these threads through
`spawn_thread`.

## Reproduce

```sh
python3 research/work-items/RE-012-i3927-thread-forever-census/verify.py          # check
python3 research/work-items/RE-012-i3927-thread-forever-census/verify.py --write  # regenerate records.json
```

Python 3.12.3, capstone 5.0.7, numpy 2.3.5, the shared `tools/x86_115.py` image loader (which checks
the SHA-256). The binary is only read. Output is in [offline.log](offline.log).

The verifier rejects five corrupted copies: a name byte, a name length, a slot reader moved to the next
GOT word, a byte of `publisher-visor` and the alerter loop's second-pass seed. Each produces a finding.

## Limits

- The census covers `e8`/`e9` rel32 references to the launcher and the watcher, RELATIVE relocations,
  and `call`/`jmp`/`mov` reads of the slot on instruction boundaries of complete FDEs. A computed address
  or a pointer in a non-RELATIVE data word would escape it.
- Writer sets follow fall-through and direct jumps only. A jump-table edge into a checked range would not
  be seen. The alerter argument derivation assumes `rsp` is fixed after the prologue of `0x5a69e60`.
- Whether each launch runs is conditional: `0x5a69e60` returns before the loop for some inputs
  (`0x5a69ef7`..`0x5a69f2a`), and the startup futures choose their arms by mode. Mode attribution is
  open, as in the Tokio census.

Next question: which of the 8 + 24 launch sites each of run-validator and run-non-validator reaches,
using the arm partition of [RE-012-i3927-validator-gossip-fallback](../RE-012-i3927-validator-gossip-fallback/README.md)
for the sites in `0x2aeaef0`, `0x2cb6500`, `0x2af0660` and `0x2cbbbe0`.
