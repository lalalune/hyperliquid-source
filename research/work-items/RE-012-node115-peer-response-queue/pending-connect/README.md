# RE-012 #3927 · Queue connect suspension and cancellation

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 6c03d5d73da148848aee2acdd7a56440970a0068. Change types: non-ui.

## Evidence

Proof of change: [socket completion](../socket-completion/) previously
returned an isolated Pending. Independent MIT Rust in
src/node115-peer-queue/connect/registration/completion.rs and
completion/pending.rs now retains the address and deadline with that
socket, resumes readiness before polling time and consumes ownership
on explicit cancellation or expiry. Normal helper returns only.

Runtime logs: offline.log contains toolchain, source hashes, ELF FDEs,
selected text VAs (file offset VA minus 4096), table bytes (identity
mapping), relocation rows and probe results. At 0x2b680ab result 3
selects saved state 3 at +0x1ee. Entry 3 of 0x604ac4 resumes at
0x2b68089. Nonzero timer result returns tag 3. Zero returns 2 and
the caller drops at 0x2cc5316 before testing for timeout. Drop offsets
0x70 + 0x188 recover the same +0x1f8 through 0x60b9c0 entry zero.
At 0x2caaf60 the [saved tags](../registration-resume/) select +0x90,
whose +0x18 is the +0xa8 close guard. The shared 0x26ead80 takes
the fd, so even removal failure cannot trigger a second close on
normal return. Cancellation calls 0x2c9f690. The single-address
initialization at 0x2b783c4 leaves no earlier error to dispose of.
The two trailing flag clears are implicit in consuming the Rust state.

Test results: 10240 traces per profile across two deadline modes, 256
registration low bytes, four fds and five continuations. Trace bytes
encode deadline seconds, P suspension, little-endian epoll offset,
C close, R release, X timeout, I invalid fd, E readiness failure or
G option read followed by greeting. Noncanonical inputs test branches
only. 31 mutations rejected. 33 tests per profile and strict Clippy
passed. Historical outputs differ only in hashes (replay.diff).
Baseline make verify passed. Shared make catalogue-check reported
stale README.md.

## Replay from repository root at this revision

~~~sh
w=research/work-items/RE-012-node115-peer-response-queue
p=$w/pending-connect
python3 -B "$p/check.py" | sed 's/ *$//' | diff - "$p/offline.log"
bash "$w/draw/test.sh" | diff - "$p/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --locked --offline --all-targets -- -D warnings
for x in reconnect-result socket-completion; do
  python3 -B "$w/$x/check.py" | sed 's/ *$//' | diff -U0 "$w/$x/offline.log" - | tail -n+3
done | diff - "$p/replay.diff"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

No target execution, real descriptors, unwind model, placement or gate.
Assumes valid driver. Next resolve registration release behind 0x2c9f690.
