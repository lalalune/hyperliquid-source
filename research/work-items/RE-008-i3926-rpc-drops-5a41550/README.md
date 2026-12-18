# RE-008 #3926 consensus RPC cleanup at 0x5a41550 and 0x5a43ad0

The question is whether one nested Rust future accounts for both the standalone
cleanup and the middle path of a three-wait caller. Static evidence only, Linux
x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference tree c4e583b495. New MIT source in futures.rs. No gate change.

## Reproduce

Run in repository root with Bash, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-drops-5a41550
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-drops-5a41550-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/result.log"
    cmp "$d/result.log" "$p/offline.log"
    sha256sum "$d/probe/main.o" "$d/result.log"
done
objdump -d -Mintel --start-address=0x5a41550 --stop-address=0x5a41649 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a43ad0 --stop-address=0x5a43b80 artifacts/node/115/hl-node
```

Both runs gave object 9d6a5cace39532fd71a18e84a0486c01daa37dd792b7de2a094af17709338c59
and log 3ce77cdf1d8638ec7bfb37cf755819c7c450cb3968896422e103cb5341282ec6.
The verifier replays against bodies.bin and census.json. Its initial capture
used the same command with --record. No captured or probe executable was run.
The standalone rustc probe uses std and the allocator adapter from
RE-008-node115-consensus-identity-batch-18/source/channels.rs
(b236eb32c8c0527fdf6bbd87ba89d8c6d8e3c81a8fddc7cf92050f9f9aa52f05).
No Cargo graph is needed. The linker tolerates unresolved allocator imports
for this static probe. census.py uses the existing comparison routine in
RE-008-i3926-forward-drop-5a3ad30/census.py
(f774e8bb1e65b418af543bfc909551d5d337ae12a186c21bd11fda8e13e6cf2c).

## Evidence

All bounds are half-open ELF virtual addresses from .eh_frame. Linear decode
of the full caller [0x59f73d0,0x59f988b) gives direct calls to the outer drop
at 0x59f8791 and 0x59f96dd and the stage drop at 0x59f94f1. The same caller
references node/src/consensus/network.rs 207:38 at 0x59f7aa3 and
node/src/consensus/rpc.rs 244:115 at 0x59f9188. It calls all three underlying
helpers directly too. See offline.log for bytes and addresses. The allocation
to consensus follows these callers and the nested control flow.

The outer byte at +0x10 selects three paths. Value 3 tail-calls 0x5a5b2e0
with +0x18. Value 5 requires byte +0x800 equal to 3 before tail-calling
0x5a45960 with +0x30. Value 4 embeds the stage at +0x18. The standalone
stage tests +0xb38, +0xb20, +0xb19 against 3, in order. The outer path tests
+0xb50, +0xb38, +0xb31. With all three active the same helper 0x5a47f20
gets +0x78 standalone or +0x90 embedded. Both paths then conditionally
free the inner and outer buffers in order. The standalone capacity/pointer
pairs are +0x60/+0x68 and +8/+0x10. The outer pairs are +0x78/+0x80 and
+0x20/+0x28. The first state test gates both releases, the other two gate
the inner wait and inner buffer. Cleanup on unwind from 0x5a47f20 covers
both buffers. The two FDEs are disjoint and each is counted once.

## Implementation and comparison

The Rust hypothesis uses a three-await async block, async fn stage, nested
waits and Vec<u8> locals. The compiler emits all state dispatch, deallocation
and landing pads. The saved fields, explicit storage wrapper and opaque wait
types are layout witnesses. The Rust future names, niches, original field
types and what the waits do remain unknown.

| Complete FDE | Bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| [0x5a41550,0x5a41649) | 249 | 224 | 213/213 | 9 |
| [0x5a43ad0,0x5a43b80) | 176 | 156 | 148/148 | 7 |

bodies.bin holds both unmodified object functions in table order. The only
masks are four-byte PLT32 and GOTPCREL fields with addend -4. census.json
lists offsets, destinations and raw differences. The verifier checks object
symbol roles, local linked helper destinations and target operands. Placing
those references at the observed VAs predicts both full target bodies.
The free slot at 0x64df4a0 resolves by RELATIVE to 0x635de30. The PLT jump
at 0x63f0a50 resolves through the _Unwind_Resume import. The probe and node
agree on compared object and linked unwind records including CFA programs
and LSDA call sites. No unwind padding is masked.

## Controls and limits

The default inlining threshold leaves a 56-byte outer drop. Threshold 500
inlines the stage while retaining its standalone symbol. Growing the nine
saved bytes to ten keeps both extents but changes byte 72 of outer and byte
24 of stage. Removing the tuple owner leaves stage text unchanged and adds
four trailing zero CFA bytes. The verifier checks this difference explicitly.
It also tests a single bit change at each of 425 byte positions, checking
masked changes by destination, and rejects both one-byte extent mutations.

The three opaque drop bodies each compile to 76 bytes. Target lengths are
198, 202 and 302 respectively for first, inner and last. The verifier independently
checks these destinations against the archived RE-012 client-deadlines,
chunk-write and frame-read placements. This supports connect, transfer and
read cancellation in that order. Those bodies retain their existing transport
credit. Building all three in this same probe, polling, data and vtable identity, complete caller reconstruction, original
compiler settings and final link placement remain open. The previously
registered parent at 0x5a3a2c0 (consensus identity batch 30) calls 0x5a41550
at 0x5a3a2d7 with +0x150. That probe uses an opaque helper. Its bytes receive
no additional credit here. Next reconstruct the state transitions in the caller
at 0x59f73d0 that reach each cancellation path.
