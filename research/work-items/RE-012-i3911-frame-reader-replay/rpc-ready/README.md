# RE-012 #3911 | RPC completion with a sibling in the timer slot

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
replayed at d2fce813225f42e06457e2f894da9071655bb8e8. Only this packet changes.

## Evidence

The sibling rpc-wheel-lifetime invoked drop externally after three pending
polls. Here the second poll of ELF VA 0x5ab4390 itself completes the read.
run.log records FDE bounds, hashes, instructions and 14 observed branch
sites decoded from displacements with four distinct ELF relative slots.
The new direct edges are 0x5ab4b2d and 0x5ab547a to 0x5a52490 and
0x5ab4be9 and 0x5ab5531 to 0x5a47120 and 0x5a462f0 respectively.
The wrapper reaches 0x5ceafd0 via 0x64dfe40. At the callback the lock
is held, both links clear and the deadline is all ones. Sample here
because successful header completion can reuse storage during body read.
Waker 11 drops once even though the resumed context carries ID 22.

The Rust model predicts 96 rows. Inputs are body flag, handle tag,
sibling present, wheel time and outcome (ok, scripted error x, EOF e).
The first poll reads one header byte or the header and one payload byte.
The p event reports waker, level and occupancy mask. After release d11
the columns are deadline cleared, entire 6240-byte wheel restored, read
capacities, new bytes charged, payload or error, allocations and frees.
The interpreter also compares 64 sibling bytes and checks unlock.
Only successful header resumption charges nine more bytes. Both body
failures free the buffer. Controls change one interpreter byte each at
0x5ce2a32 and 0x5ceb0c4, independently breaking restoration and sentinel.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-ready
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

All 96 rows matched both optimized standalone builds. Toolchain and
flags appear in run.log and run.sh. ready.py adapts rpc-wheel-lifetime
using the same static interpreter, single-thread XADD, scripted socket,
clock, allocation, handle and callback boundaries. No captured execution,
compiled Rust identity, normalization, full graph, registration or gate
claim. Next check a pending body transition after header cancellation
within one poll, including both successive slot memberships.
