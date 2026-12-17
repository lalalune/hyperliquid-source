# RE-012 #3927 · Suspended queue greeting, outer expiry and receive admission

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 54494e5d6af437ba377b172e279f64dd70c2d9c8. Change types: non-ui.

## Evidence

Proof of change: [framing](../greeting-frame/README.md) left ownership
and queue continuation to the caller. Independent MIT Rust in
src/node115-peer-queue/connect/registration/deadline.rs consumes the
send, retaining the payload, sender and stream across a pending return.
The outer callback supplies the timer poll result for the same attempt.
No clock comparison is synthesized from the two timeout constants.

Runtime logs: offline.log gives tool versions, FDE hashes, focused ELF VA
instructions (file offset VA minus 4096), relative table entries and GOT
bindings. On a blocked write (RAX 2 at 0x2b7b02c), the chunk poll at
0x2b7b086 goes through 0x5ce94c0 to 0x5cf2d30. A nonzero result saves
pending and returns 1. The caller saves +0x548=3 and +0x1ee=4. Tables
0x604ac4 and 0x604af0 then resume at 0x2b684ab without rebuilding.
Only this suspended send reaches 0x2b68be1 in the modeled step.
Its second poll is on the outer state. Nonzero returns +0xa0=3,
branching to 0x2cc73c3. Zero returns 2. The queue calls 0x2c870b0
before the timeout branch to 0x2cd4190. At state+0x70, table 0x60b9c0
entry 1 routes to 0x2ca414d. Saved tag 3 selects sender cleanup at
0x2ca5820, payload free and stream release at 0x2c9d280 in that order.

Chunk expiry instead reaches 0x2b7b17d. Assuming normal nonzero error
construction, it joins write failure with a completed sender and nonzero
RDX. After payload disposal 0x2b68515 directs errors to logging and
0x2b68b13 releases the stream before the retry delay. With zero RDX,
0x2b686da passes the stream and selects 1000 or 4000000000 by the first
[flag](../first-connect/README.md). Receiver input +0x20 becomes +0x28.
After successful header read, 0x2b79038 zero extends the length and JAE
admits equality. The same bound reaches the decoder slot 0x64e7790.
This specializes the [shared receiver](../../RE-012-node115-listener-limit-binding/README.md)
to the queue caller. No assertion about subsequent typed limits.

Test results: test.log records 33 tests per profile. Each offline probe
checks 12288 traces across all first bytes, three second bytes, four
write outcomes and two outcomes per timer. W C O X mean write, chunk
poll, outer poll and release. P E R S mean pending, expired, retry and
receive. S includes the little-endian bound and eight admission bytes.
Inputs repeat when branches bypass timers. Nonboolean bytes test predicates
only. 42 mutations rejected. Prior replays change only registration.rs
digest lines and diff context. No new compiled window or gate.

## Reproduce from root at this revision

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/greeting-arbitration
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --offline --locked --all-targets -- -D warnings
python3 -B "$p/greeting-frame/check.py" | sed 's/ *$//' | diff - "$p/greeting-frame/offline.log"
bash "$p/greeting-frame/replay.sh" | diff -U0 "$p/greeting-frame/replay.diff" - | tail -n+3 | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Use the initial-link directories per greeting-frame. Static only, with
scripted I/O. No descriptor operations or target execution. The callback
abstracts TLS admission, timer registration and wake effects. Error kinds
are adapter choices. No logging, drop internals, unwind or active retries.
Next connect 0x2b68b26 to the delay poll and same-address retry.
