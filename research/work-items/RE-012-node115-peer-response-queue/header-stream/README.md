# RE-012 #3927 queue to asynchronous stream header

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb6eaf0b659dfc0d789fa5b0f5f24cfaeade8671. Independent MIT Rust
in src/node115-peer-queue/connect/registration/deadline/receive/header.rs.

## Evidence

Change types: non-ui

Proof of change: The [timer caller](../timed-header/) previously took
a scripted prefix callback without a task context. start_async_header
and poll_async now retain a pinned read across suspensions, forwarding
the current waker to the read and deadline polls. Both interfaces share
arbitration and cleanup. The probe goes through Attempt, socket readiness,
greeting send and the actual net-utils Stream::read_header future with
an in-memory AsyncRead. It links existing locked libraries separately.
No change to the transport implementation or dependencies.

Runtime logs: offline.log includes toolchain and source identities, ELF
VAs (text file offset VA minus 4096), FDE hashes, complete 517-byte header
disassembly, selected caller ranges, tables, mutations and trace hashes.
0x2b78ec4 calls 0x2b780d0. The fixed span reaches the locked addition
at 0x2b78150. State 3 in the two signed-relative tables goes through
0x2b78129 to 0x2b78171, skipping the addition and reloading length
and cursor. The progress test at 0x2b781ba distinguishes another
iteration from early EOF. The success path swaps the first four bytes
and retains the fifth. The parent tests the inclusive length bound and
exact marker. The transport comparison already exists in
[stream polls](../../RE-012-node115-tcp-stream-polls/).

Test results: 4480 cases and 50110 equal trace bytes per profile. Two
modes, five headers, 32 pause masks, 14 routes (success, EOF or error
at each byte, inner expiry, outer expiry, cancellation). With no pause,
expiry and cancellation inputs cannot interrupt a ready read. Digits
give remaining bytes, I/O inner/outer timer polls, E elapsed, S stream
release, X expired, T timeout, F EOF, R provider error, Y/N transform,
L rejected length. Length outcomes append four big-endian bytes.
Each record ends with requested-byte delta and synthetic wake count.
The latter tests the adapter, not target scheduler behavior. Fourteen
instruction changes rejected. 33 crate tests per profile, strict Clippy
and prior timer replay passed with just the header.rs hash updated.

## Replay from repository root

~~~sh
set -eo pipefail
p=research/work-items/RE-012-node115-peer-response-queue
u=$p/header-stream
python3 -B "$u/check.py" | sed 's/ *$//' | diff - "$u/offline.log"
bash "$p/draw/test.sh" | diff - "$u/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --locked --offline --all-targets -- -D warnings
python3 -B "$p/timed-header/check.py" | diff -U0 "$p/timed-header/offline.log" - | tail -n+3 | diff - "$u/replay.diff" || test "${PIPESTATUS[*]}" = "0 1 0 0"
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~

The probe uses a synthetic descriptor and separate matching stream key.
Only reconstructed code runs. No runtime driver, captured execution,
socket operations, new byte match, registration or gate. Next connect
the admitted length and transform flag to the body chunk poll.
