# RE-012 #3927 · Cancel a suspended queue receive

Node-runtime Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 900761e8c26402f76d02704790fb86b5aa5e7876. Non-UI offline work.

## Evidence and implementation

Previously Step::Receive supplied only a socket and limit. Independent MIT
src/node115-peer-queue/connect/registration/deadline/receive.rs adds an
ownership handoff for pending reads. It uses Rust field drop order to
release the driver, timer, optional body allocation and stream. Dropping a
saved read cancels it. Resumption takes back the same resources without
releasing them. Existing Cargo.lock, no new dependencies.

offline.log gives ELF VAs (text file offset VA minus 4096), FDEs, bytes,
GOT and table evidence. The frame poll at 0x2b788e0 writes the pending
sentinel and saves stage 3 or 5 at receiver +0x48. Receiver +0x228
relative to timeout puts that tag at +0x270. The caller at 0x2b687c4
takes the sentinel edge, saves 3 at +0x471 and 5 at +0x1ee and polls the
outer deadline. The [greeting arbitration](../greeting-arbitration/)
queue tail handles the same expiry result. Destructor 0x2c870b0 adds
0x70. Thus table 0x60b9c0 index 2 selects 0x2ca40d0 and offsets
+0x401 and +0x200 recover both nested tags.

Stage 3 calls 0x2c92940. Stage 5 calls 0x2c91ef0 then tests capacity
at +0x218 before passing pointer +0x220 to the deallocation helper.
The latter path clears +0x201 even at zero capacity. Both release the
stream at +0xd8 and clear +0x17c. Landing paths repeat outstanding cleanup
including the buffer check at 0x2ca421a. See [receive-drop](../receive-drop/)
for exact compiled timer cleanup and driver last-owner behavior. Header
and body are inferred names. Consuming state represents cleared flags.

## Results and replay

96 cases in each profile, 2160 identical trace bytes against static
expectations, 19 instruction mutations rejected. Each starts at successful
socket readiness, sends a greeting and supplies a suspended read. Both
modes, header or body capacities 0/1/4096, immediate expiry, cancellation
or resume then expiry, normal or single injected driver/timer/stream
panic. Trace order is wire, deadline seconds, optional saved offset/tag
triples and on resume the limit and deadline, then D driver, T timer,
optional B allocation witness, S stream and panic bit. B is a fixture
marker alongside the Vec. No allocator interception. 33 crate tests per
profile. Four earlier replays differ only in current source hashes,
including upstream sender changes. Historical logs preserved.

From repository root using the logged toolchain

~~~sh
set -eo pipefail
d=research/work-items/RE-012-node115-peer-response-queue
p=$d/receive-cancel
python3 -B "$p/check.py" | sed 's/ *$//' | diff - "$p/offline.log"
bash "$d/draw/test.sh" | diff - "$p/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --offline --locked --all-targets -- -D warnings
tmp=$(mktemp -d)
for x in greeting-arbitration retry-delay reconnect-result pending-connect; do
  echo "$x"
  python3 -B "$d/$x/check.py" >"$tmp/$x"
  sed 's/ *$//' "$tmp/$x" | { diff -U0 "$d/$x/offline.log" - || test $? = 1; } | tail -n+3
done >"$tmp/history"
echo done >>"$tmp/history"
diff "$tmp/history" "$p/replay.diff"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Only active suspended reads with the originating attempt are modeled.
No captured execution, I/O, full receiver, LSDA validation, compiled
window or gate claim. Next resolve the nonpending frame result at
0x2b687ca including the distinct completion cleanup helpers.
