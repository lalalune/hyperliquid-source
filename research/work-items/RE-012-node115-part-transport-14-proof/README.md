# RE-012 #3911 | Owned TCP chunk retries and attempted bytes

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b4817022ae0737c414368847ad8a44fc441a6828 plus the source hashes in
[offline.log](offline.log). Component transport, worker part-transport-14.

## Evidence

- Change types: non-ui
- Proof of change: [Receiver](../../../src/node115-owned-tcp-receive/src/lib.rs) previously consumed one host event at a time. poll_chunk drives the short-read loop, charges each requested interval once even on suspension before byte one, and polls the supplied deadline only after a pending read.
- Test results: Eight existing and [three new tests](../../../src/node115-owned-tcp-receive/tests/poll_chunk.rs) passed. Two corrupt ELF inputs were rejected. Removing the waiting guard in a disposable Rust build produced the expected failure, 5 versus 1 after wrap. Only the mutant fails in the log.
- Runtime logs: [Static comparison and independent Rust runs](offline.log). No target execution. Crate-wide cargo +1.95.0 fmt --check --manifest-path src/node115-owned-tcp-receive/Cargo.toml reports pre-existing formatting differences in tests/adversarial.rs. Both edited files pass rustfmt.

From the repository root run

```sh
P=research/work-items/RE-012-node115-part-transport-14-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/replay.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-owned-tcp-receive/Cargo.toml --target-dir work/t14 -- --test-threads=1
```

[Replay](replay.py) reads four signed PC-relative FDE starts and ranges
directly from .eh_frame at the indexed addresses, hashes their complete
bodies, resolves selected relocations and checks selected Capstone branches.
It runs the Cargo command above, then tests the mutant under work/.
Timings, process IDs and build paths can vary.

## Observations

The [owned progress analysis](../RE-012-node115-owned-receive-progress/)
binds the frame slice to the read helper. The [stream poll work](../RE-012-node115-tcp-stream-polls/)
already describes attempted accounting in net-utils. Here the specific
question is whether a zero-fill suspension repeats that charge in this
owned adapter.

At 0x2b7971a the caller invokes 0x2b698f0. Its byte at +0xb0 indexes
signed offsets from 0x604b28. Entry 0 selects 0x2b69964, loading the
stream and requested length from +0x70 and +0x80. The stream's +0x60
pointer supplies the base for lock add [rdx+0x10],rcx at 0x2b69977.
Entry 3 selects 0x2b699a0, loading capacity and filled without visiting
the add, even for filled zero. The retry at 0x2b69a0a also skips it.

The call at 0x2b699db reaches 0x5cdfa50 with a recv import at 0x5cdfb29.
Changed remaining length loops until empty. Unchanged length reaches
early EOF. Provider pending saves 3 at 0x2b69a77 and reaches the wait
call via 0x64e1358. Its result byte OR 2 distinguishes caller state 3
(saved at 0x2b79b0c) from 2 (error construction through 0x2b797bd).
Only zero passes 0x2b79832 to advance the outer cursor. Replay redirects
entry 3 to the charge path and flips JNE to JE separately in memory,
checking both independently of the file digest.

## Interpretation and limits

The only locked dependency is node115-tcp-frame-plan. The existing step
owns the buffer and terminal transitions. step_frame and step_frame_timed
add callback-based decoding and timing. The new raw poll returns the same
wire handoff and leaves those wrappers unchanged. It must be used from
the first poll with one counter. A supplied pending deadline models tag 3,
expiry models 2. Relaxed ordering, borrowed fragments, rejecting overlong
host fragments and yielding between chunks are host choices. Tests include
4,000,000 plus a one-byte tail, EOF, error, timeout and ready-read priority.
No native timer policy, TLS, scheduling, socket, integrated decode loop,
atomic source ordering or compiler identity is established. No new
registerable byte window or gate change.
