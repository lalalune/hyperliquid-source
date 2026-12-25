# RE-012 #3911 | RPC header and body timer handoff in one poll

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ca7ba59ffe446d7c14794ea7fccf6092f84f7819. Only this packet changes.

## Evidence

The rpc-ready replay ended the second poll with a result. Here one
interpretation of the reader (ELF VA 0x5ab4390) spans both timer lifetimes
across three polls. In poll two the call at 0x5ab4b2d reaches 0x5a52490,
which cancels through slot 0x64dfe40. After removal and release of waker
11 the body path calls 0x5ce94c0 at 0x5ab5421 through 0x64e1358.
At the registration jump 0x5ceae3e the entire 6240-byte wheel already
equals its pre-header snapshot, including any sibling. RCX now points
to future+400 instead of future+376. Completion releases waker 22.
run.log gives FDE ranges and hashes, disassembly and the 14 observed
edge encodings checked against displacements and four relative slots.

Inputs are handle tag, header sibling flag, frozen wheel time, additional
scripted clock delay in ms and payload bytes before the second suspension.
Wheel time varies independently of clock inputs to exercise slot boundaries.
At wheel time 39936, deadlines 39999 and 40000 select slots 63 and 113.
The latter shares the header slot despite unequal deadlines. At time
40000 only the equal deadline among 40001 through 40003 shares it.

Each i gives link offset and tick followed by wheel equality before insertion.
P3, P5 and R1 give status/state, read capacities and incremental byte charge.
Each p gives stored waker, deadline, flattened slot and sibling link flag.
Each d gives released waker and deadline sentinel check. Last fields give
returned payload and final wheel equality. The interpreter checks all 384
mask bits against heads, both active lists, unlock and final sibling bytes.
Corrupting one interpreted byte at 0x5ce2a32 breaks wheel equality at
handoff and completion. At 0x5ceb0c4 it breaks both deadline checks.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-handoff
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

All 84 rows matched two optimized standalone Rust builds. Versions and
options appear in run.log and run.sh. handoff.py adapts rpc-ready with
the same interpreter and single-thread XADD, scripted socket, allocation,
handle, clock and waker boundaries. No captured execution or scheduler
timing claim. No compiled identity, normalization, registration or full
gate requested. Next test overdue body insertion when the wheel has
already advanced past the computed deadline.
