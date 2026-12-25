# RE-012 #11360 | Does an expired peer dial release its registered descriptor?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4190923548482ac3296aa74f458e236154f14328.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-repoll covered AL=1 from the timer.
At ELF VA 0x5a67089 supply AL=0 instead. The connector selects tag 2
and calls 0x5a3ef40. Through 0x5a55a90 (signed table at 0x9393c0),
0x5a41f10 and 0x5a5be00 the pending stream reaches 0x4ee5320.
It replaces the descriptor at registration+24 with -1 before removal.
With -1 already present it skips removal and close.

For a live synthetic fd, 0x5964710 calls epoll_ctl(driver_fd,2,fd,0)
at 0x5964731. Even after simulated failure it increments the token
count and appends the token under the driver lock. It writes both
lengths and on reaching exactly 16 calls 0x475aea0 with driver+68
(inferred wake). The caller disposes of a nonzero packed error via
0x4e509c0 and calls close once at 0x4ee5380. The sentinel prevents
a second close at 0x5a5be24. Release via slot 0x64dfe30 precedes
the formatting call at 0x5a67157. The inner timer field at dial+0xa30
has tag 2 here. No general timer destructor claim.

Test results: 256/256 standalone Rust predictions match interpreted
x86_115 paths. [offline.log](offline.log) includes import bindings,
tool versions and mismatches from threshold, sentinel and errno mutations.

Runtime logs: [native.txt](native.txt) lists half-open FDE hashes and
visited instruction bytes including stops. [frames.log](frames.log)
records state, connect return, timer AL, fd, initial length, errno
(0 means success), registration tag, stop, events, removal result,
final fd, published and vector lengths, token count, append indicator
and shared count. Synthetic registration uses the same runtime as the
timer, counts 3 and 10, capacity 32 and uncontended lock. Driver offsets
0x240 and 0x160 use distinguishable descriptors. Sentinel and nondefault
tags probe branches without asserting natural reachability.

## Reproduce

From repository root on Linux x86-64

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-expiry
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Inherits errno setup through repoll. Registration, readiness, timer,
copy, imports, wake and release slot are scripted. No sockets or captured
execution. No Cargo dependencies, byte comparison, masks, registry or
gate claim. Contention, growth, last references and unwind paths remain
open. Next trace the expiry report through the peer caller.
