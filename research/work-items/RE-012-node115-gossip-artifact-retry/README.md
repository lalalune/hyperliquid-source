# RE-012 · When does gossip retry, replace or keep an artifact?

Component `node-runtime`, Linux x86-64 node #115. All addresses refer
to `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Validation](validation.txt) includes the revision and working-tree hashes.

## Evidence

Change types: non-ui

Proof of change: [The startup and poll implementation](../../../src/node-runtime/src/artifact/update.rs)
connects the [artifact reader](../RE-012-node115-gossip-artifact-envelope/)
to the [shared voter policy](../RE-012-node115-gossip-artifact-snapshot/).
It distinguishes failure to acquire text from failure to interpret or
authenticate it. A remote failure at cold start can leave the policy
empty. A later failed poll leaves the published policy in place.
[Runtime tests](../../../src/node-runtime/tests/gossip_artifact_retry.rs)
and [application tests](../../../src/hl-node/tests/gossip_checkpoint.rs)
exercise these decisions with synthetic IO and public signer outcomes.

Test results: Each of two release builds matched 1,401 text acquisition
and remote index cases, 192 starts and 392 single polls. Across those
584 starts and polls there were 128 empty starts, 48 loaded starts,
42 replacements, 308 kept policies and 58 write failures reaching the
panic boundary. Twelve altered instructions changed outcomes or traces.
The debug tests passed 109 runtime and 26 selected application tests.
The first repository-wide run had failures. The log lists affected test
files, intervening catalogue failures and subsequent focused checks.

Runtime logs: [Offline commands and results](validation.txt),
[index fixtures](indexes.tsv), [lifecycle decisions](lifecycle.tsv),
[public addresses](addresses.tsv), [ELF records and mutations](records.json).
The interpreter supplies all process output, clock calls and storage.
The target and its shell commands were never executed. No remote traffic,
real keys, chain operations or external writes. Application tests use
synthetic files and loopback connections.

## Acquisition boundary

The index and the indexed file both reach 1535e50 through 64e0ed0,
at 15882a6 and 50d99c3. 1535e5f supplies the array at 466aa8 of
three doubles (1, 3, 10). The first attempt at 1561c3f precedes any
delay. The retry at 1561da2 follows a duration conversion through
64e0f70 and clock_nanosleep at 1561d14. The success branches exit
immediately. Four failed attempts reach the format at 44b859 with
the last error. The interrupted call control returns 4 with 250 ms
remaining from the first second. It observes the remaining time being
waited before the next attempt. Rust delegates the completion of each
wait to the caller.

[retry.py](retry.py) interprets the entry at 1535e50 through return.
The command builder sees a fixed inert token. The process primitive
returns a launch error, a nonzero status, or a byte buffer with status
zero. 1536823 tests the status, 15368b7 validates UTF-8, and 153694f
trims the result. A bad status or invalid UTF-8 consumes an attempt.
A valid text buffer ends this loop even if the index or signed content
will fail later. Formatting and allocation of errors are boundaries.
The test label is the literal used for an indexed download. The index
caller supplies a separate label at 4305a3 to the same retry routine.

The index comparison resumes at 15882ac with that returned buffer.
An optional leading plus is consumed at 158835f. A sign alone fails.
After the leading plus, 17 or more bytes use the checked multiply
and add path at 15883b6. Both loops require ASCII digits. Empty text,
negative numbers, embedded spaces, suffixes and overflow are covered,
including late invalid digits after large prefixes. The three modeled
failure types are combined through all prefix lengths up to three,
each with 33 valid UTF-8 endings. All 81 four-failure combinations
are also present. Rust compares reads, waits and the index requested.
Numeric error discriminants are retained for reference.

## Cache and publication

The cache descriptor at 649dbf8 names `node_artifact_2`.
59429e0 selects the four-byte extension at 459f60 and the formats
at 43d024 and 44f615. The resulting filename is `node_artifact_2.json`
under the configured hyperliquid_data directory. The JSON path in
50db530 reaches 5258780 at 50db75e. A decoded cache value goes through
50da0e0 with no expected index. A cache miss at 4ec729f and a
verification failure at 4ec734d converge on the warning at 4ec7468.
The remote name at 649dca0 is `node-artifact-2`. Its active index
uses the suffix at 433785. Both startup and the updater build the
indexed JSON name with 439f00.

An index error at 4ec74a9 or a download error at 4ec7522 drops both
errors and constructs an empty ring, absent optional fraction, zero
threshold and zero index. The updater still receives this zero
index on chains 2 and 3. A successful download passes through
5942c00 before the initial lock is constructed. A successful cache
hit skips the download and write. Local and Sandbox skip all reads.

The updater uses an unsigned strictly increasing comparison at 4e4cccd.
The warning sites for index and download failures have relocated
locations in node/src/artifact.rs at 56:33 and 50:45. Both reach the
same five-second wait as stale announcements and successful writes.
Both cache write sites carry 77:31 and unwrap nonzero errors. A failed
save reaches 5942c7e or 4e4d405 before publication. 4e4d231 and
4e4d2cf advance the thread index and replace the policy after a
successful write. The writer location is 42:54.

## Validation boundary

[lifecycle.py](lifecycle.py) builds on the snapshot interpreter. It
uses the actual startup and updater control flow, synthetic cache,
index and downloaded-policy returns, storage results and reporting
callbacks. It checks both the updater's private index and the bytes
in the lock. An interpreted save failure stops at the panic call.
The Rust tests catch the matching panic. Native spawn arguments are
recorded and checked by the interpreter. Rust exposes one poll per
call. No thread scheduler, concurrent writers, subprocess, transport
or filesystem policy is installed. The caller supplies those operations.
The save callback receives the verified JSON text for the cache codec.
Its on-disk serialization is a separate question. Error text and
log formatting are outside the compared decisions. No normalization,
compiled-byte identity, complete helper, relocation, data or whole-ELF
closure or progress gate is claimed.

## Reproduce

Run at the root on Linux x86-64 with pinned cached dependencies. Use
fresh target directories for the release builds. The adjacent JSON
interpreter takes a reference binary argument. This packet's acquisition
and lifecycle projections never request a digest from that boundary.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-artifact-retry
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py" "$d/signed-reference"
for n in 25 26; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

