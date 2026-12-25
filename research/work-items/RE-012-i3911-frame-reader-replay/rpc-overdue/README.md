# RE-012 #3911 transport | RPC body expiration during registration

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e. Only this packet changes.

## Evidence and comparison

The rpc-handoff replay only reached future body ticks. This extends that
fixture from the RPC reader at ELF VA 0x5ab4390 through its body timer call
0x5ab5421, registration jump 0x5ceae3e and insert call 0x5cea8d0.
The unsigned comparison at 0x5cf689f includes equality. The elapsed path
returns tag 1 and the link, and 0x5cea8f1 stores the deadline sentinel.
The initial assumption that every waker release sees a held driver lock
failed at equality. The drop jumps through +24 at 0x5a524df with lock
byte zero. No body unlink occurs. In contrast a future insertion followed
by completion releases via 0x5ceb0ff with lock byte one.

run.log records FDE bounds and hashes, focused bytes, 14 observed edges
and four relative slots. Rows begin with handle tag, header sibling flag,
wheel time, injected delay in ms and partial body length. Wheel time is
frozen independently of the scripted clock. Each i gives link offset,
tick and wheel restoration flag. P/R show poll state, read capacities
and charge. Each p gives waker, tick, flat slot and sibling flag. Each d
gives waker, sentinel flag, link pair, lock byte and release site.
The last field checks all 6240 wheel bytes. Sibling bytes must survive.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-overdue
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

108/108 rows matched two standalone optimized Rust builds. 72 returned
the checked timeout text and one size-nine free during poll two. 36
suspended and delivered the payload on poll three. Changing JBE to JB in
interpreter memory turned equality into successful completion. Changing
the cancellation sentinel broke both release checks. Tool versions and
flags are in run.log and run.sh. Same single-thread XADD and scripted
socket, handle, allocation, clock and waker boundaries as rpc-handoff.
No node execution, timing guarantee, compiled identity, masks, window
registration or full gate. Next check expiration on the first header poll.
