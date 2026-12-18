# RE-011 #3922 · Which simulation results survive into unwinding?

Component evm-rpc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Base af2f3f58c4. Static, bounded to result and input destruction.
No acceptance changes.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU binutils 2.42. From repository root with work/
available, no linking, execution of targets or probes, or network.

```sh
set -e
d=research/work-items/RE-011-i3922-simulation-unwind
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/cleanup.py" >work/cleanup.log
cmp work/cleanup.log "$d/offline.log"
for pair in 29e7280:29e729d 29e9de0:29e9dfd 29ebee0:29ec01d 2a4dc20:2a4e38e 2a52d40:2a5362d; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
```

[cleanup.py](cleanup.py) composes [roots.rs](roots.rs) with the MIT
[call result](../RE-011-i3922-call-result/output.rs) layout and the allocator
and Api enum from [task-stages](../RE-011-i3922-task-stages/stage.rs).
The estimate build uses the unchanged [estimate harness](../RE-011-i3922-estimate-cancellation/harness.rs)
as a module and the [call allocator and driver](../RE-011-i3922-call-cancellation/app.rs)
with the entry qualified. No external crate dependencies. Use --write for
the records and blob, --register for the four new dependency comparisons.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) binds the FDEs, source hashes, raw differences, target and object fields, landing pads and caller bytes. [cleanup.bin](cleanup.bin) holds two distinct unplaced compiler bodies.
- Test results: Two independent compilations agree. The comparator rejects a short FDE, opcode change, missing field and redirection to the wrong destructor even when the masked comparison passes. An extra execution variant changes byte 2. Reducing the override value from 24 words to 23 changes byte 111. Both controls keep the original extent.
- Runtime logs: [offline.log](offline.log) retains commands, results and mismatches. Static only.

All addresses are ELF virtual addresses with exclusive ends. Following
the worker edges in [permit lifetime](../RE-011-node115-eth-call-permit-lifetime/)
and [lock ownership](../RE-001-node115-foundation-lock-owned/), the two
lock paths at 0x29c1ee0 and 0x29c87b0 each have two calls into one body.
The eth_call body is 0x2a4dc20..0x2a4e38e, the eth_estimateGas body
0x2a52d40..0x2a5362d. Selected exception table entries cover these pairs.

| Call site | Cleanup call | Result at rsp + | Estimate site | Cleanup call | Result at rsp + |
| --- | --- | --- | --- | --- | --- |
| 0x2a4df20 | 0x2a4e2ac | 0x270 | 0x2a530c7 | 0x2a53535 | 0x1b0 |
| 0x2a4df8c | 0x2a4e2c7 | 0x80 | 0x2a53175 | 0x2a53558 | 0x30 |
| 0x2a4e0e4 | 0x2a4e2e2 | 0x130 | 0x2a53330 | 0x2a5357d | 0xa0 |
| 0x2a4de2e | 0x2a4e2fc | 0x80 | 0x2a52f84 | 0x2a5359b | 0x30 |

Each left pad unconditionally passes its stack location to one of three
functions. All three compare the first word to 0x8000000000000002.
Equality adds 16 and jumps to 0x29ef330. Inequality jumps to 0x29e2fc0
with the original pointer. Each right pad instead compares the first byte
to 0x25, skips on equality, and otherwise directly calls 0x29ef330 on
that same address. A second unwind at any of the eight cleanup calls
reaches a call through 0x64df4c0 to 0x1680cab.

This supports separate ownership of execution and state on the call side
and a non-owning success tag on the estimate side. The shared error
destructor has [independent evidence](../RE-012-info-error-cleanup-115/).
0x29e7280 also has four direct callers within 0x2a07040, which the
estimate body calls at 0x2a52ef1 and 0x2a532b0. The outer result tag
does not describe all intermediate results.

The [earlier input comparison](../RE-011-i3922-estimate-cancellation/)
covered two references from the suspended child. A full .text scan
for direct E8/E9 references, checked at instruction boundaries from FDE
starts, finds ten references to 0x29ebee0. Three are from the child,
two from job cleanup, two from the handler poll, one from the lock
wrapper and two from the simulation body. The latter use +0x1b0 and
+0x3e0 at 0x2a535cd and 0x2a5360d. No RELATIVE pointers to any of the
four new windows were found. Indirect references remain possible.

## Implementation and limits

| Complete FDE | Raw equal | Outside fields | Fields |
| --- | --- | --- | --- |
| 0x29e7280..0x29e729d | 23/29 | 21/21 | 2 |
| 0x29e9de0..0x29e9dfd | 23/29 | 21/21 | 2 |
| 0x29ec000..0x29ec01d | 23/29 | 21/21 | 2 |
| 0x29ebee0..0x29ec000 | 268/288 | 264/264 | 6 |

Four qualified windows, zero raw-equal bodies. 337/375 raw and 327/327
outside twelve four-byte PLT32 or GOTPCREL fields, addend -4. All
three result copies use blob offset zero, giving 317 distinct compiler
bytes. No first-party credit. Binding checks local object symbols,
GOT destinations and the unwind PLT. Decoded frame programs and the
input's 32 exception bytes agree. No vtable or literal operands occur in
the four windows. The scanner does not establish exclusive ownership.

The one-unit build at inline threshold 300 matches the result and
its outcome child, but execution is 249/797 bytes. Threshold 350 matches
execution while expanding the result to 318 bytes. The four-unit estimate
probe uses ThinLTO. Five existing helper matches are witnesses only.
Opaque transaction, account and API error bodies differ. Private types,
indirect payload drops, exact compiler partition, whole-image placement
and the component denominator remain open. Next compare the normal
and unwind releases around the two calls to 0x2a098b0 within 0x2a4dc20.

## Worker unwind paths

The separate [worker probe](worker.rs) uses the
[task-release](../RE-011-i3922-task-release/) output layouts, the
[permit-wait](../RE-011-i3922-permit-wait/) hypothesis of a permit plus
an f64 and the same cached Tokio 1.53.1 and tikv-jemallocator 0.6.0
builds as task-release. The opaque request and worker allow unwinding.
The stand-in submit operation preserves the argument boundary. Neither
a private type nor a simulation implementation is claimed.

After preparing both locked directories as described in task-release,
run from repository root. [build-worker.sh](build-worker.sh) uses one
codegen unit, ThinLTO and a threshold of 350. The link outputs stay in
work/ and are never run. This additional comparison has no registrations.

```sh
d=research/work-items/RE-011-i3922-simulation-unwind
for out in work/spawn16a work/spawn16b; do
    bash "$d/build-worker.sh" "$out"
done
python3 -B "$d/worker.py" work/spawn16a work/spawn16b >work/worker18.log
cmp "$d/worker.log" work/worker18.log
```

[worker.json](worker.json) records both complete mismatched extents,
hashes and the selected exception paths, including raw bytes from each
release landing pad through the permit call. [worker.log](worker.log)
summarizes the two builds. The shared 0x2abdb30..0x2abdbb1 permit drop
matches in all four objects with 105/129 raw, six fields and matching
exception bytes. This is an existing witness. The compiler calls the
worker Arc slow path directly, whereas the target uses slot 0x64e6f18.
The polls are 2,375/2,614 bytes at 0x2b215d0 and 2,448/2,534 at
0x2b29f80. No aligned comparison or byte credit for either poll.

* If the lock wrapper call at 0x2b21812 or 0x2b2a1c2 unwinds, the pad
  at 0x2b21f12 sets bpl to 1, or 0x2b2a88d sets r14b to 1. Following
  worker Arc decrement and any returning slow path, that flag selects
  permit drop at 0x2b21f41 or 0x2b2a8ba.
* Unwinding from add_permits_locked at 0x2b21872 or 0x2b2a220 reaches
  0x2b21edc or 0x2b2a84c. The corresponding lock_slow uses the same
  pad. It decrements the pool Arc, then drops the result via 0x2aa7cc0
  or conditionally the error via 0x2ab9db0 when the estimate tag differs
  from 0x25. It clears the flag and joins the worker Arc cleanup,
  skipping the separate permit destructor.
* [worker.py](worker.py) follows these branches separately in target and
  object coordinates. Changing the submit flag to zero is rejected for
  both target polls. This constrains cleanup order if the selected calls
  unwind and subsequent cleanup returns. Actual panic reachability,
  waiter effects and scheduler behavior remain unresolved.
