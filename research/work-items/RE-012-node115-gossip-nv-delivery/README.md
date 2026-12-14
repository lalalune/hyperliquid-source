# RE-012 · When does the NV stream hold or deliver a batch?

Component `node-runtime`, Linux x86-64 node #115. All addresses refer to
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision and exact working file hashes appear in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: The [NV stream](../../../src/node-runtime/src/peer_sync/nv.rs)
joins the [retained Client verifier](../RE-012-node115-gossip-client-batch/)
to execution. [The application](../../../src/hl-node/src/gossip.rs)
authenticates a batch against the same locked stake history, proposer
schedule and certificate context that determined its readiness. The
[loopback control](../../../src/hl-node/tests/gossip_batch.rs) serves a
two-row response, admits the first into the buffer and rejects the
completed batch on its synthetic signer without sending either row.
The [error formatters](../../../src/node-runtime/src/error.rs) now use
the observed parent round and the fixed closed-channel message.

Test results: Both fresh release builds matched the [delivery cases](../../../src/node-runtime/tests/nv_stream.rs)
on 632 scenarios from 129 response bodies. The interpreter observed
498 timer polls. Fourteen branch or conditional-move inversions changed
outcomes. Debug tests passed 113 runtime tests and 28 selected application
tests. The initial repository-wide run had failures. The log lists
affected files and subsequent focused checks.

Runtime logs: [Offline results](validation.txt), [wire bytes](bodies.tsv),
[inputs, outcomes and traces](decisions.tsv), [ELF evidence and controls](records.json).
Only the independently rebuilt Rust code ran natively. No captured
executable, public network, private key or chain operation was used.

## From a single row to a proof-bearing batch

The [append boundary](../RE-017-node115-replay-worker-first-append/)
is called at 5a8982e via slot 64ebfd0. The new comparison follows
5a897e0 from its initial entry to completion, including timer
resumptions. It runs the append at 5a89540 with an initially empty
vector and the actual growth helpers at 5962620 and 5963650. Fields
refer to the original object offsets in hex.

* The selected incoming parent is checked against the successor of
  the last buffered row or the last sent round at F+110. A mismatch
  returns decimal 48 and the incoming round at +8. It precedes the
  capacity check. The display arm at 564af3a reads just that round.
* A row with no proof can append to at most 99 prior rows. A further
  unconfirmed row yields 46 and the 27 bytes at 93ba20, preserving
  the old buffer. A row carrying a proof can follow all 100. It
  moves the vector, resets the source and appends to the moved vector.
  The extra word from A+340 is the final proof QC's +40 field.
* 5a89986 samples the initial warning time. Each iteration checks
  closure before polling the [retained buffer](../RE-001-node115-nv-stream-execution-wait-loop/).
  A closed receiver yields 57. A committed round above F+110 yields
  30 before reading the override, the same diagnostic tag as 4fae265.

## Readiness and delivery

5a817b6 looks up `nv_override_fraction` before acquiring the execution
lock. A present finite value replaces the current fraction at +88 only
if strictly smaller. This includes negative values. Signed zeroes,
subnormals, infinities and NaNs are compared as raw output bits.
An override remains applied even on a later verification failure.

5a8182c reads the history base at +20 and 5a8185c the execution round
at +60. These are the state fields used by the
[stake provider](../RE-008-node115-nested-certificate-decision/).
The upper bound is the larger of base plus 2,000 and execution plus
201, both saturated at the unsigned maximum. A committed round at or
above the bound releases the lock and waits. The next attempt samples
the setting and lock again. The warning predicate at 154ce40 requires
strictly more than 60 seconds since the initial sample or last warning.
At 5a89d98 the [timer](../RE-001-async-duration-step-2f760-115/)
reaches 5a2f8f0 with zero seconds and 10,000,000 nanoseconds. Delayed
completion returns 69 and stores continuation 3 in both state bytes.
The rebuilt callback waits until the timer is ready.

A lower committed round reaches 4facd10 under the lock. Verification
failure sends nothing. Successful rows reach 581b0c0 in order after
unlock. Each row moves F+110 only after publication at 5a81a48.
A closed queue midway through preserves the already advanced round.
The iterator releases the remaining rows. Both closure paths use tag
57, displayed by 564ae56. The normal result is 68.

## Comparison boundary

[delivery.py](delivery.py) extends the previous batch comparison.
It operates on synthetic initialized owners with extra references.
The first zero-length check attempted to read the empty vector's
dangling pointer 8. The comparison now reads rows only when present.
The instruction decoder lacks byte cmpxchg and register-count shld
at the reached sites. Four packet-local operand records check their
exact encodings and use the existing execution semantics. The direct
call returning the optional fraction requires preserving xmm0.
No shared tool was changed.

[scenarios.py](scenarios.py) supplies the clock, override results,
timer responses, execution advancement and queue closures. The
comparison checks result tags, retained counts, publication order,
final rounds, stored fraction bits, warning fields and completed waits.
The interpreter also checks pending states. The Rust IO contract
exposes a completed wait. Synthetic recovery, rule and stake results
are inherited from the batch comparison. Allocator internals, reporting,
actual threads, contention, public interoperation, queue wakeups,
cancellation and the broader bootstrap loop are outside this comparison.
There is no normalization, compiled-byte identity claim, whole-ELF
or relocation closure, or progress gate change.

## Reproduce

Run at the repository root on Linux x86-64 with the pinned cached
dependencies. Use fresh directories for the release builds.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-nv-delivery
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py"
for n in 31 32; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
