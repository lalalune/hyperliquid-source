# RE-012 · When may a retained gossip batch reach execution?

Component `node-runtime`. All VAs below refer to Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base commit, input versions and working tree hashes are in
[validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: [The batch verifier](../../../src/node-runtime/src/peer_sync/batch.rs)
accepts the typed Clients returned by the [gossip RPC decoder](../../../src/node-runtime/src/gossip_rpc.rs).
[Application integration](../../../src/hl-node/src/gossip.rs) supplies
consensus block admission, certificate verification and signature recovery
using a single execution snapshot. The caller supplies stake history,
hardfork context, quorum fraction, proposer selection and last sent round.
The batch must finish verification before any Client is published.

Test results: The [typed comparison](../../../src/node-runtime/tests/gossip_batch.rs)
matched 601 interpreted cases on each of two fresh release builds. There
were 246 successes and 355 rejections over 17 distinct result tags in
total. Fourteen branch inversions changed the result. The debug run
passed 112 runtime tests and 27 selected application tests. The
[application control](../../../src/hl-node/tests/gossip_batch.rs)
checks a missing stake set and verifies that the consensus recovery
implementation rejects the fixture signature when the proposer is listed.
The repository-wide suite had failures. The log lists affected files and
subsequent focused checks.

Runtime logs: [Offline validation](validation.txt), [target instructions,
FDE hashes, relocated calls and controls](records.json), [request results,
input bytes and signature traces](cases.tsv). The bytes are synthetic
successful RPC response bodies. Only independently rebuilt code ran
natively. No captured executable, external network, private key or chain
operation was used. RPC transport tests use loopback.

## Joining the receiver and the verifier

The [outer waiter](../RE-001-node115-nv-stream-execution-wait-loop/)
reaches 5a81650 through slot 64ebfc8. The call at 5a818ca passes the
16-byte owner pairs and the last published round from +110 to 4facd10.
The [publication analysis](../RE-017-node115-replay-block-publish-advance/)
identified where the returned pairs go. Here the comparison starts at
4facd10 and goes through both calls to 5b2b500, the complete decision
paths at 4fadcc0 and the final commit proof at 4fae100. The interpreter
checks both owner words, in order, on success. Rejection releases one
reference to each owner, including earlier accepted and later untouched
rows. It starts with two references per owner to exclude the slow drops.

* The empty result is 21. At 4facdd8 the first call receives no previous
  fingerprint. A proof on a nonfinal row yields 26 at 4fadd99 before
  testing the round. The first round must match the last published round.
* The [following link](../RE-017-node115-retained-batch-parent-link/)
  uses the saturated successor and the previous variant-zero Block digest.
  A round mismatch yields 22, then a digest mismatch yields 23. A direct
  parent uses the QC round for both the comparison and increment. With a
  timeout, the comparison uses the extra QC when present or the primary
  QC otherwise. The increment always uses the timeout round.
* The signed Block gate 57e8970 precedes the [attachment checks](../RE-017-node115-retained-attachment-digest-order/).
  Each raw attachment must match its own Keccak-256 digest (24). The list
  of those digests must then equal the ordered header list (25). Empty
  and unequal lists, the sponge rate boundary and single-byte changes at
  every digest position are covered.
* The last row requires a proof (27). Its signed Block goes through
  57e8970. Its additional certificate goes through 595fd20. The
  [proof caller](../RE-008-node115-block-certificate-caller/)
  then compares the original Block digest against the child's selected
  QC hash (29), the child digest against the additional QC hash (30),
  and the child's round against the saturated successor of the original
  Block round (31). The caller already supplied a saturated successor
  at 4fae0f1. Success uses decimal 46.

The [wire reader](../RE-001-node115-client-block-success-grammar/) retains
vote rows before map construction. The Rust adapter applies the
[QC and TC normalization](../RE-008-node115-certificate-long-sort/)
before serializing either parent. It retains the last row per 20-byte
key, in ascending order, including around the 64-key boundary. It uses
the constructed calendar value and little-endian signature limbs.
The [prior direct-QC digest comparison](../RE-017-node115-retained-decoded-fingerprint/)
is extended here to both timeout layouts, duplicate signers and times
on both sides of the epoch.

## Comparison boundary

[runner.py](runner.py) uses the repository's x86 interpreter and two
representations of each [synthetic case](rows.py). Rust reads the actual
wire bytes. The interpreter receives constructed owner fields and
independent signing bytes. It executes the signed front end, including
the stake lookup round and recovered-address comparison. It supplies a
one-member stake tree, controlled recovery, block-rule results and
nested vote-verifier results. The actual nested decision 595fd20 checks
the pair and round relationships. The digest callback at 57e8d40 uses
the normalized logical header associated with each pointer. The sponge
callbacks hash the byte range passed to the update routine. Both use the
repository's independent Python Keccak. The first harness assertion
included the six padding bytes after the delimiter. It was narrowed to
the 218 bytes actually initialized through the word store at 4fadedc.

The Rust cases compare admission order, signer inputs, normalized Block
digests, nested vote reachability and final tag. The application check
uses real recovery only for the rejection case. This does not establish
acceptance of a live signed batch. Allocation, full certificate storage,
consensus helper internals, journaling, the surrounding wait and
publication loop, scheduling and concurrent execution remain outside
the comparison. No compiled byte identity, normalization mask, relocation
closure, whole-ELF equivalence or progress change is claimed.

## Reproduce

Run at the repository root on Linux x86-64 with the pinned cached
dependencies. Use fresh directories for the release builds.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-client-batch
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py"
for n in 29 30; do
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
