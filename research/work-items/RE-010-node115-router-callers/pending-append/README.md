# RE-010 #3924 delayed append and reply

Action-dispatch, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 75c8c652c2de7d788a1c2de2944af23a7c4b0a81 stopped at Deferred.
The new wrapped_queued path returns a typed reply and retains stream rows.

## Reproduce from root

~~~sh
d=research/work-items/RE-010-node115-router-callers/pending-append
python3 -B "$d/replay.py" | diff - "$d/static.log"
python3 -B "$d/../wrapped-handlers/replay.py" | diff - "$d/../wrapped-handlers/static.log"
python3 -B "$d/../verify.py" | diff - "$d/../wrapped-handlers/caller.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test preflight_delay --test callers --test handler_admission --test stream_handlers --test replies --test wrapped_handlers --test pending
sha256sum -c "$d/inputs.sha256"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Static offline, Python 3.12.3 and Capstone 5.0.7. static.log gives linked
ELF VAs, FDE hashes and selected original instructions. The relocated
call at 0x2c69416 passes exchange +0x40c0. Input +0x74 goes to the
update, but 0x3becffc uses +0x60 (original address) for the counter
entry before expiry. The vacant linear path 0x3f18976 supplies zero.
Keeping a zero entry on expiry is inferred from this call order.
The tree comparison uses signed date and unsigned seconds and nanos.

Interpret 0x3bed271 through 0x3bed2a7 then supply the existing bucket
vector at 0x3bed6d2. Supply the clone result at 0x3bed6e5 and model
memcpy at 0x3bed79f with spare capacity. Stop at 0x3bed7fe. The
0x148 stride and offsets agree with the consumer at 0x27049fe.
Tag 13 carries exchange +0x28, optional sequence or zero, and due time.
Cases list sequence presence/value, user/global counts, prior length,
resulting counts and length, tag and five reply fields, then row deadline
pair, action word, metadata and user hex, conversion and context tag.
Original user differs from the update key in Rust. 48/48 cases passed
and mutations of both saturation conditions and the reply tag changed
outputs. Deadline 8249 rejects with 0xd0, 8250 appends. 126 focused
Rust tests passed. rust.log omits compiler diagnostics. Prior inputs are
historical. make verify passed before edits. catalogue-check reported
stale README.md on this base, left for the coordinator.

The projection borrows action referents. No allocator, clone internals,
tree conversion, unwind, compiled identity, normalization or gate claim.
Next trace the extraction cutoff and counter removal into stream dispatch.
