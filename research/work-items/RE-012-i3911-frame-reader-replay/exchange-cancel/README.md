# RE-012 #3911 | What does cancelling an RPC frame read release?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6c728013a32501697b5f81d36ebfee6633a67e48. The prior terminal-race
test returns a socket result. Here the read remains suspended. The new
src/net-utils/tests/frame_reader_replay_115.rs case drops the owner.

## Evidence

ELF VA bytes in static.log, exact FDEs and ordered events in replay.log.
At 0x5a6b78c the RPC poll takes storage at +0xa68. Pending writes 3
at +0xcb1 and 5 at +0xa18. The outer elapsed path at 0x5a6b7f6 reaches
0x5a6ba32 with +0x8e0. The wrapper 0x5a44990 adds 0x70 before calling
0x5a41000. This puts the exchange at +0x950 and the frame at exchange
+0x118. The dispatch reads +0xc8, +0x361 and +0x160, hence the last
is exactly frame +0x48. The caller sets the header timing byte to one.

replay.py runs 0x5ab4390 to Pending and passes that same memory to the
outer destructor. It supplies the two enclosing state bytes, a synthetic
six-byte description allocation, high reference counts and outer timer
entry tag 2. The parent socket, clock, runtime and allocator boundaries
apply. Stream destruction stops at 0x5a50650 and returns to the wrapper.
The caller itself is inspected statically. An initial zeroed outer entry
hit the parent's unexpected timer cancel stop at 0x5ceafd0. Tag 2 skips
that call per 0x5a52494. Registered timers remain unresolved.

For header state 3 the drop calls 0x5a47120 on frame +0x50. For body
state 5 it calls 0x5a462f0 on +0x88 and releases the original nine-byte
allocation before the description. Both reach the stream then outer
timer cleanup. Handle deltas are relative to suspension. Untimed header
state 4 is a synthetic negative. Changing each of three state comparisons
in interpreter memory skips the nested release. No capture was executed.

## Comparison and reproduction

bind.py reuses the retained Rust object slice and field offsets from
RE-012-i3911-exchange-future-drops at the base above. Across the full
[0x5a41000,0x5a411c7) FDE 418/455 bytes agree raw, 399/399 outside
fourteen four-byte relocation fields listed in bind.log. Five fields
on the read arm resolve to the two timer helpers, two frees through
0x64df4a0 and the stream tail. Each one-bit displacement control breaks
the binding. This adds poll-to-drop evidence to an existing comparison.
No new build of that object, credit, registration or gate requested.

From repository root with versions in static.log and locked dependencies

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/exchange-cancel
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/static.sh" | diff - "$q/static.log"
python3 -B "$q/replay.py" | diff - "$q/replay.log"
python3 -B "$q/bind.py" | diff - "$q/bind.log"
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml --features async-tcp --test frame_reader_replay_115
```

tests.log retains the Cargo result tail. Three tests passed, previously
two in terminal-race/after.log. The owned async Rust harness checks mock
socket release, read sizes, retained charges and no reported blocks for
three prefixes. Native free order is interpreter-only. Remaining gaps
include the stream destructor, last-reference behavior, unwind paths,
the other nine relocations here and whole caller identity. Next trace
the registered timer cancellation boundary and its waker release.
