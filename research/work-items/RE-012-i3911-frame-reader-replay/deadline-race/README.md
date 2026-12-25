# RE-012 #3911 | Which deadline is polled at a short tail?

Transport, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 104195ae6ebc9ee1981e2c03f7a682217aba4ce1.
src/node115-frame-stream previously lacked timer input (before.log, first
15 lines of the new deadline test build). The offline reader now accepts
a scripted timer poll after readable input. FrameError gains Timeout.
Existing feed calls treat timers as pending. No changes to net-utils.

## Observations

ELF virtual addresses and original bytes are in static.log. replay.log
records exact FDEs, relative relocation targets and per-poll tuples of
socket request sizes, additional charged bytes, cumulative timer polls,
cumulative duration arguments in seconds and result. None means pending.
RPC [0x5ab4390,0x5ab5b4d) and listener [0x2b788e0,0x2b79e2e)
branch on the header timing byte at +8. Reversing the JE at 0x5ab43f5
or 0x2b78945 in interpreter memory suppresses the timed partial-header
failure and reproduces the untimed trace. Header timer calls at 0x5ab4ab6
and 0x2b78eec use slot 0x64e1358 resolving to 0x5ce94c0. The same slot
appears at 0x5ab5421 and 0x2b69a61, the latter inside the listener body
helper [0x2b698f0,0x2b69ae1) called at 0x2b7971a.

Both readers agree on seven scripts each. In tail_ready, the five-byte
header and 3999999 raw bytes leave one byte pending in the first chunk.
Completing that chunk starts another 20-second duration and charges one
additional byte. Delivering the last byte with the timer scripted elapsed
succeeds without another timer poll. In tail_partial the new tail stays
pending and its scripted elapsed timer produces tcp_read_exact. This
injects an immediate elapsed response, without claiming that real time
advanced. A partial two-byte body keeps the original duration across polls.

## Independent Rust comparison and replay

tests/deadline.rs checks the seven cases via feed_with_timer. The exclusive
body end is a local identifier for a chunk's timer. The callback represents
the timer result only when queried. No clock or scheduler is implemented.
The parent interpreter's scripted boundaries apply plus a 12 MiB heap,
initialized program name, zeroed time storage and skipped progress sink.
The node is never executed. Run from the repository root on Linux x86-64
with versions in static.log and the crate lock.

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/deadline-race
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/static.sh" | diff - "$q/static.log"
python3 "$q/replay.py" | diff - "$q/replay.log"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-frame-stream/Cargo.toml
```

20 tests passed. Cargo logs omit the workspace prefix. No compiled comparison,
masks, helper or data closure, window registration or gate requested.
Next check EOF and socket errors racing elapsed timers after partial reads.
