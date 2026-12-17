# RE-012 · Which keyed signatures count during gossip startup?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All virtual addresses refer to `artifacts/node/115/hl-node`. Base
`043140db1f03cf49f10d462436a5f385ad28abb3` with the working-tree hashes
in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: [state_quorum](../../../src/node-runtime/src/connections/quorum.rs)
accepts either startup layout. The caller supplies local keys, expected
signers and the fraction for maps. The [application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
sends three map greetings over loopback. A zero fraction still rejects
invalid first signatures using the real public recovery context. With
synthetic recovery, a duplicate that loses one of two matching keys at
fraction 0.5 leaves the first page unread and creates no checkpoint.
Restoring that key publishes the checkpoint even though the two keys
have the same signer.

Test results: The [Rust test](../../../src/node-runtime/tests/gossip_maps.rs)
matched the ordered recovery calls, complete signature bytes and final
tag for 1,223 fixtures on both independent release builds. The static
interpreter visited 6,364 instruction addresses in 9,809,153 steps
including setup. Eight independent single-byte changes each reversed
a decision. All 101 runtime tests and 24 selected application tests passed.

Runtime logs: [Offline results](validation.txt), [inputs and comparisons](cases.tsv),
[ELF bytes, FDE extents, projection and altered outcomes](records.json).
No captured code ran. No signing, keys from users, chain actions or
public networking. The application tests used local synthetic storage.

## Observations

The first vector reader at 273935b uses 24e80f0. Calls at 27393a7
and 27393d7 produce two 32-byte containers. The latter wrapper calls
232be90 with 2455370. The [projection](evidence.py) adds separate byte
tags for both descriptors to the [admission trace](../RE-012-node115-gossip-state-admission/).
The tags reach 2ad8738 at +468 and 2ad8a57 at +488 respectively.
On the flat branch, associating each clone result with its source
places them at +350 and +370 on the stack, followed by the first
32-byte hash at +390. The clone bodies are outside that projection.
The corresponding tree calls are 2464120 and 2467470. The return
buffer of 29d0dd0 is passed separately in R8 to 56471b0 via 64e7370.

Both 2dafd30 and 2dd25f0 use 96-byte rows. The first 20 bytes are
the key and the signature starts at +24 (decimal). Lengths from two
through twenty take 26c75f0. Longer inputs take 4f3b0f0 or 4f3b530.
Both wrappers call 2318520 before comparing the resulting length
to 64. The smaller containers reach 24d0960, the larger ones reach
23abf60 or 23b6cc0. In both layouts, observed recovery order matches
ascending unique keys with the last occurrence retained. Rust uses
ordered insertion to reconstruct this behavior.

5647226 hashes the height and first hash. 56472bd collects values from
the first map for the [chain-specific list](../RE-012-node115-gossip-signer-quorum/)
at 56472e4. Failure skips the entire second scan. On success 56472f8
selects the local container at +10 and 56473b1 reads the fraction
at +30. The collection at 564741d reaches 561b550. Each peer key
is looked up first, via 57faad0 or tree comparisons of 20 bytes.
A miss skips recovery. A hit repeats the vote hash, calls 1536a90
through 64e0ad8 and compares all 20 recovered bytes with the local
value. Recovery failure and address mismatch reach 5630000 with
tags 7e and 12e respectively. Both skip that key. Success contributes
the key, so distinct keys can count separately for the same signer.

The scan precedes the signed-zero test at 564742f..5647435. Either
zero accepts. Otherwise 5647486..564748a rejects if the product of
the fraction and local count (+28) is ordered and greater than or
equal to the matched count. An unordered result accepts. The tests
include signed zeroes, adjacent fractions, nonfinite values and
empty maps. These are arithmetic observations at the gate. Which
fractions can be set upstream is a separate question.

## Comparison boundaries

[machine.py](machine.py) extends the
[signer interpreter](../RE-012-node115-gossip-signer-quorum/policy.py).
It supplies decoded rows at the vector boundary and runs both native
sort and compaction paths from ELF bytes. The independent scratch
buffers are prepared right then left to reuse the result tag slot.
Local containers are a ring with wraparound or a single tree leaf.
Tests include reversed and interleaved rows, repeated keys across sort
boundaries, one-byte changes at each key and signer position, and sizes
up to 128 plus extra duplicate and first-list rows. The hash stub checks
all 40 input bytes. Recovery checks the entire marker digest and each
65-byte signature before returning the result in cases.tsv. See the
[vote hash](../RE-012-node115-gossip-vote-hash/) and
[public recovery](../RE-010-node115-action-public-recovery/) packets.
Timing, logging, error destruction and allocation are modeled. The
first scratch allocator reused a growing vector in place, overlapping
a tree at 20 matches. The corrected allocator moves and copies the
old contents, poisons the old range and checks free sizes. Both
scratch outcomes are preserved in the log.

The case file uses hexadecimal big-endian addresses with leading zero
bytes omitted, decimal signature IDs and exact binary64 bit patterns.
The eight controls change the first result branch, zero and threshold
branches, signer comparison, success tag comparison, recovery branch
and both forms of key lookup. Only interpreter code reads change.
Control tuples give the status, hash count, two compacted lengths,
recovery IDs and skipped error tags. All visited instruction starts
and sizes are checked with Capstone. Visited counts refer to fixtures,
not complete function or code coverage.

## Reproduce

From the repository root on Linux x86-64 with the versions and offline
dependencies in validation.txt and two fresh target directories, run

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-map-quorum
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/evidence.py"
for n in 17 18; do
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

## Results and limitations

No compiler byte comparison, masks, full data or relocation closure,
whole-node run or progress gate is claimed. The repository-wide run
had failures, listed in validation.txt. Remaining work includes full
peer deserialization and error reporting, deeper local trees, the
configuration supplier and complete startup integration. Which local
state supplies the 56 bytes returned by 29d0dd0?
