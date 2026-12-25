# RE-012 #3911 transport | Which RPC waker fires after an idle repoll?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb. Only this packet changes.

## Evidence

rpc-wheel-lifetime stopped at cancellation. Here fire.py adapts that
fixture and feeds the very same wheel to the driver after two Pending
polls, then polls again without socket progress. No scripted elapsed
result or scripted wheel pop. The fixture calls driver ELF VA 0x5ceaa20
with the lock address and sampled tick. It does not simulate parking.
The call at 0x5ceaa76 reaches 0x5cf6510, whose unsigned branch at
0x5cf6597 admits equality. The next-expiration helper 0x5cf6390 has
six separate calls to 0x5ce2a80. The first edge count estimate of 14
missed five of those sites. run.log checks signed branch destinations
and ELF RELATIVE slots for observed edges and records exact FDE hashes.

At or beyond expiry the driver dispatches waker 22 through +8 at
0x5ceac16 after unlock and cache clear. The subsequent timer poll
still clones 33 before returning elapsed. Cancellation drops 33
without another wheel removal. One tick early the poll displaces 22
and suspends again. Only then does the fixture invoke the nested drop.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-driver-fire
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

run.sh records tools and flags. Two optimized standalone Rust builds
agree with 48/48 interpreted traces. Rows start with body flag, handle
tag, initial wheel time and sample minus deadline. c, d, p denote clone,
drop and saved payload. w gives wake ID, lock and cache. Then elapsed,
cache and deadline sentinel flag precede repoll events, status and state.
Final 1 checks all 6240 wheel bytes. Changing JA to JAE suppressed
equality firing. Changing callback displacement to 24 caused drop.
Same single-thread XADD and scripted IO, handles, clock, allocation
and vtables as rpc-wheel-lifetime. No captured execution, machine-code
identity, masks, registry or gate claim. Next compare socket completion
and errors after actual wheel firing.
