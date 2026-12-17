# RE-012 #3927 queue header timer and arbitration

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0b628bc9a0258f8d7c63ea0e054bb268accd4ff5. Static observations
and independent MIT Rust in src/node115-peer-queue/connect/registration/deadline/receive/header.rs.

## Evidence

Change types: non-ui

Proof of change: Previously the caller supplied a preselected suspension.
Receive::start_header now creates one timer and Header::poll drives the
prefix, inner deadline and outer deadline in that order through resumption.
No untimed stage 4 on this fresh queue path. The third byte at 0x2cc512c
is fixed to one independent of both flags. The four copies verified in
[connect-deadline](../connect-deadline/) put it at 0x2d1 - 0x150 + 0x70
= 0x1f1. Two 0x550 copies preserve it up to 0x2cc52bf. Via +0x1eb and
+0x230 it becomes receiver byte 8, excluding the jump at 0x2b78945.

The binary64 40.0 reaches the same integral duration converter via
0x64e0f70. Time at +0xd0 is for elapsed measurement. The second clock
sample determines expiry, with signed overflow sent to the fallback.
Tag 3 in all three tables resumes at 0x2b791f9 without rearming.
Only discriminator 2 polls the timer. Its zero return takes timeout.
Both ready paths release driver then Sleep. Only completed prefix results
call the elapsed helper. The unsigned inclusive bound and marker equal
to one govern the handoff before allocation. See also
[receive-cancel](../receive-cancel/) for outer expiry and teardown.

Runtime logs: offline.log includes versions, FDE hashes, selected ELF
VAs (text offset VA minus 4096), native bytes, tables, relocations and
controls. C clock, P prefix, I inner, O outer, D driver release, T timer
drop, S stream release, E elapsed, X expired, F timeout, R read error,
L length rejected, 0/1 accepted transform flag.

Test results: 450 cases per profile, 15120 trace bytes each, 13 instruction
mutations rejected. 33 tests per profile and strict Clippy passed.
connect-deadline, receive-cancel and ready-result replayed with only
the source hash changes in replay.diff for the latter two.

## Reproduce from root

~~~sh
set -eo pipefail
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/timed-header
python3 -B "$q/check.py" | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --offline --locked --all-targets -- -D warnings
for x in receive-cancel ready-result connect-deadline; do
  python3 -B "$p/$x/check.py" | sed 's/ *$//' | diff -U0 "$p/$x/offline.log" - | tail -n+3 || test $? = 1
done | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Offline builds use existing Cargo.lock. No captured execution. Normal
callbacks with normalized clocks only. Scheduling, overflow fallback,
error construction and body processing remain external. No compiled
match, registry addition or gate. Next implement partial prefix reads.
