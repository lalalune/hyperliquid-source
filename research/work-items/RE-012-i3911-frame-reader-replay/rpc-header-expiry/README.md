# RE-012 #3911 transport | First header poll at the wheel deadline

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 00b797ec6a4f13467475323ef59a08a818e5472b. Only this packet changes.

## Evidence

rpc-overdue required a previously suspended header. Here the initial
RPC poll reaches a socket boundary with zero through four header bytes
consumed. Wheel time is fixed independently of the scripted clock, one
tick before, at or one tick past 40002. No elapsed result is injected.

At ELF VA 0x5ab43f1 the reader checks future+8. For timed Pending
the call at 0x5ab4ab6 uses relative slot 0x64e1358. With a future tick
the fallthrough at 0x5ab4ac4 stores state 3. For an elapsed tick the
wheel branch at 0x5cf689f takes equality too. Cancellation and release
through 0x5a524df occur in the initial poll with lock byte zero.
The error names tcp_bytes, distinct from tcp_read_exact on the body.
The untimed Pending case suspends in state 4 without touching the wheel.
EOF and socket errors bypass the timer poll in both modes.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-header-expiry
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Tool versions, flags, FDE hashes, focused bytes, ten observed branch
sites and four relative slot checks appear in run.sh and run.log.
Rows start with handle tag, timed flag, wheel time, progress and socket
event (p pending, e EOF, x error). i gives link offset, tick and initial
wheel equality. d gives waker, sentinel flag, link pair, lock and release
site. Last fields give poll state, capacities, charge, checked outcome,
allocation and free counts and wheel equality over all 6240 bytes.

180/180 rows matched two standalone optimized Rust builds. 120 terminal
reads preserved their IO outcome. The 60 Pending inputs yielded 30 P4,
10 P3 and 20 immediate timeouts. Inverting the header branch in memory
changed timeout to P4. Excluding equality from insertion changed it to P3.
Same interpreter and single-thread XADD, clock, handle, waker, socket
and allocation boundaries as rpc-overdue. No captured execution, compiled
identity, masks, registration or full gate. Next trace waker replacement
on a second Pending poll without socket progress.
