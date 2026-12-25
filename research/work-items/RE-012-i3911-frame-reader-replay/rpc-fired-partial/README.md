# RE-012 #3911 transport | Partial RPC input on the poll after timer service

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5937d964f96a08e2f63561ce9e4283ded7dec3fb. Packet only.

## Evidence

rpc-fired-io supplied terminal results. This extends that interpreter
to every positive split of nine bytes into prior, additional and missing
bytes, for both markers and handle tags. Driver service occurs after two
suspensions, one tick before, at or after 20005. The third poll receives
the additional bytes then Pending. No timer result is injected.

ELF VA 0x5ab53f8 calls read_exact [0x5ab3a50,0x5ab3b81).
The initial lock add at 0x5ab3a80 charges capacity. Resume at
0x5ab3a9d bypasses it. The loop at 0x5ab3ae5 retries after progress.
At 0x5ab3b1f the body cursor at future+0x210 already includes that
progress before timer dispatch through 0x64e1358 at 0x5ab5421.
All 224 elapsed cases free the nine-byte allocation and return
tcp_read_exact timeout without decoding. The 112 early cases retain
the allocation through suspension and replace waker 22 with 33.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-fired-partial
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

run.log includes versions, raw bytes, FDE hashes, verified call edges
and 336/336 traces matching two standalone optimized Rust builds.
Rows start with marker, tag, prior bytes, tick delta and added bytes.
filled samples precede timer work. c/d/w/p indicate clone, release,
wake and stored waker. Driver time, next tick and detached flag follow
service. P/R precede state, two capacities, incremental and cumulative
charge, allocations and frees. Final flag checks restored wheel bytes
after terminal return or explicit timer drop. Mutating equality at
0x5cf6598 changes timeout to suspension. Moving the charge field at
0x5ab3a84 changes 14 to zero.

Same scripted socket, clock, allocator, handle, vtable and single-thread
XADD boundaries as rpc-fired-io. Static interpretation only. No compiled
identity, masks, registration or gate claim. Next check header completion
after driver firing with body input in the same poll.
