# RE-012 #3927 · Registration ownership and nested resume

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fcb2b569f82a6a03b2c7fad38627f0796e1b7614. Change types: non-ui.

Proof of change: [descriptor handoff](../connect-ownership/README.md)
stopped at registration. Independent MIT Rust in
src/node115-peer-queue/connect/registration.rs now consumes that handoff.
On ordinary simulated returns from 0x5cf24b0 only the full first qword
equal to 2 closes stack+4 and forwards the second word, via output tag
2 and state byte 1. This goes through 0x2b78698 to the prior exhausted
error path for the fresh queue address. Otherwise three words and the
post-call fd are retained. The self-reference at +0x20 points to these
fields. The Rust borrow represents logical identity only.

Runtime logs: offline.log includes tool versions, FDE hashes, focused VA
bytes (text offset VA minus 4096), relocation rows and relative table data
(file offset equals VA). At 0x2b138b4 the relocation selects 0x5cf22f0
with ECX=1. Output byte +9 equal to 3 writes only the pending result
tag and saves state 3. The caller takes 0x2b787eb. Following dispatch
in order on next poll, +0xe8=3 selects 0x2b78344, +0x60=4 selects
0x2b78447, +0xc0=3 selects 0x2b7862d and inner +0x2c (outer +0xbc)=3
selects 0x2b13883. This reloads the self-reference and rejoins the same
poll without another registration. Byte 2 instead retains the first
word for cleanup. Remaining bytes advance to the descriptor check.

Test results: 28 tests per profile, formatting and strict Clippy passed.
3,840 traces per profile agree including 768 registration closes,
12 resumed errors, 12 repeat suspensions and 3,048 descriptor checks.
The probe changes the fd slot to check post-call ownership. Wide tags
and arbitrary bytes test machine predicates only. Records encode
little-endian closed fd and error or four offset/value pairs followed
by P, G or the error word. All 27 operand mutations rejected. Replays
of both earlier probes differ only in connect.rs digest (replay.diff).

From repository root at this increment with unchanged Cargo.lock

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/registration-resume
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
for d in first-connect connect-ownership; do
  python3 -B "$p/$d/check.py" | sed 's/ *$//' | diff -U0 "$p/$d/offline.log" - | tail -n+3
done | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Static and synthetic only. No captured execution, networking, unwind,
helper internals, compiler identity, normalization, window or gate claim.
Next resolve socket option results and cleanup after readiness.
