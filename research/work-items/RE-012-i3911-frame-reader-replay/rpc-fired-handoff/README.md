# RE-012 #3911 transport | Can a fired header hand off to a new body timer?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1695fb3ed77fe89a29cddaaff88b6b2649cca56b. Only this packet changes.

## Evidence

rpc-handoff cancelled an installed header. rpc-driver-fire kept input
Pending. This joins actual driver service and header completion. After
two suspensions with wakers 11 then 22, service runs at tick 40001,
40002 or 40003. The scripted clock delay independently positions
the body deadline one tick before, at or after the serviced time.
This is a boundary fixture, without a claim about real clock drift.

ELF VA 0x5ab4b2d calls 0x5a52490. At return the header link at
future+376 is detached even when 22 already woke. Sample here because
later body construction reuses storage. Before body timer dispatch
at 0x5ab5421 the six wheel levels equal their initial snapshot.
Registration uses future+400. With incomplete input the unsigned
branch at 0x5cf689f includes equality in immediate expiry. All 288
timeouts name tcp_read_exact. All 144 future deadlines suspend.
The signal stub at 0x5ce09a0 observes lock byte one in 96 cases
following header wake. In the other 48 the old next-tick hint is
40002 and the new deadline equals it. Complete input bypasses body
timer dispatch in 144 cases including 72 calls to 0x477f8c0.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-fired-handoff
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Two standalone optimized Rust builds agree with 576/576 interpreted
traces. run.log retains versions, FDE hashes, raw instructions, checked
edges and slots. Input fields are marker, handle tag, prior header bytes,
service delta, clock delay in ms and supplied body bytes. Ticks precede
install. c/d/w/p denote clone, release, wake and stored waker. Driver time,
hint and detached flag follow service. R/P give state, read capacities,
new charge, allocations, frees and outcome or explicit timer drop.
Final fields count signals and check wheel restoration. Equality and
wake-slot byte mutations change the trace at the same input.

Same scripted IO, allocation, clock, handle, vtable and single-thread
XADD assumptions as rpc-fired-io. Static interpretation only. No compiled
identity, masks, registration or gate claim. Next trace a second driver
service after this handoff and verify which waker receives the body wake.
