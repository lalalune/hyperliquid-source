# RE-010 #3924 • Live stack objects at displaced calls

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 7fb21303ce6dcf81776465a86ea0d38a5770512b. Static observation and
Rust comparison. No gate or registration.

## Replay from the repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-switches/router-stack
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/slots.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3, Capstone 5.0.7, rustc 1.95.0 (59807616e). Two independent
builds through reply-release/check.py of src/action-dispatch/src/dispatch.rs,
edition 2021, opt-level 3 and overflow checks. No Cargo resolution.
Only synthetic Rust tests run. The graph packet retains full unmasked
bodies and bindings. Replay checks those bytes again against both ELF
FDEs [0x2bdbaa0,0x2bdcb65) and [0x55f99b0,0x55faa79) and fresh objects.
slots.json retains path bytes, call PCs and post-call PCs as ELF VAs or
Rust symbol offsets.

## Evidence

The CFG comparison assumed stack substitutions. Tracing the actual loads,
stores and outgoing pointers independently gives these decimal RSP offsets
in both direct and timed functions.

| Live object | Rust | Target |
|---|---|---|
| 20-byte key for 41, 47, 74 | 112 | 240 |
| Simultaneous 112-byte handler output | 0 | 0 |
| 20-byte key for 63 | 272 | 0 |
| Simultaneous 12 bytes from context +96 | 112 | 112 |
| Reply at timer join | 112 | 112 |
| Start / end during elapsed | 256 / 240 | 240 / 264 |
| Frame allocation | 296 | 280 |

All 16 key submissions (four arms in four bodies) carry R13 bytes
0..19 in order through RCX for 41/63 and RDX for 47/74. Slot 63 also
receives context bytes 96..107 through RSI. On either normal result edge
before the timer join, stack reads are confined to the 112-byte result,
and writes to the future reply. Slot 63 has no result reads. Both
time arguments carry seconds then nanoseconds and fit simultaneously
beside the live reply and a conservative 32-byte reservation at RSP for
the ignored elapsed output. Sixteen mutations independently redirect
key, context and duration sources or overlap the time arguments.

The analysis starts with the observed user/context registers and assumes
normal ABI behavior and no retained scratch pointers. It covers the
calling edge of 63, excluding its mode rejection. It does not model
callee internals, padding, unused reply bytes or the exact elapsed return
layout. In particular a successful reply need not overwrite old key
bytes outside its active variant. Neither 120-byte extent gap changed.
Next test whether changing Rust temporary lifetimes can reproduce the
observed key and timer sharing without changing argument order.
