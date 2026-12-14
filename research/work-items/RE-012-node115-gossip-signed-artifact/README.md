# RE-012 · What authenticates the node policy used by gossip?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The VAs below refer to `artifacts/node/115/hl-node`. The base commit and
working-tree hashes are in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: [SignedGossipArtifact](../../../src/node-runtime/src/artifact/signed.rs)
authenticates the indexed JSON payload and constructs the policy consumed
by [gossip](../../../src/node-runtime/src/connections/quorum.rs).
[Cache and replacement tests](../../../src/node-runtime/tests/gossip_signed_artifact.rs)
exercise the two lists, index binding, publication and subsequent vote.
[Application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
checks rejection with the consensus curve and public synthetic signatures.
A rejected policy leaves the old signer map, index and threshold in place.

Test results: Two release builds each matched all 326 interpreted cases
at 50da0e0. The 118 successes include optional and absent fields,
sequence forms, reordered entries and unsigned index boundaries. The
208 rejections include 69 first-list and 27 second-list failures, 23
index mismatches, 4 duplicate keys and 85 other decoding failures.
All 14 one-byte controls changed results. The offline debug runs passed
105 runtime and 25 selected application tests.

Runtime logs: [Validation](validation.txt), [input, compact JSON, digest,
recovery trace and decision](cases.tsv), [FDE and control records](records.json).
No captured node execution, secret keys, external traffic or chain actions.
The application tests use local fixtures and loopback connections.

## Observations

The [artifact snapshot packet](../RE-012-node115-gossip-artifact-snapshot/)
follows cache and downloaded inputs through calls 4ec732a and 50d9ae6.
Their shared callee 50da0e0 receives two vector descriptors at +0 and
+18, followed by a JSON value at +30. It starts a 128-byte vector and
calls 50a3d90 at 50da162. Dispatch table 919cb8 covers null, boolean,
number, string, array and object. Array stride is 72 bytes. The object
walk uses dense 104-byte entries in stored order. The key pointer and
length are at +8 and +10, with the next value at +18. Keys and string
values use 50a3510. Decimal formatting reaches 50fbd50, 50fc010 and
the double formatter at 5d0e4c0 via 64e13d0. The fixtures exercise
non-ASCII strings, control escapes, signed zero, positive and negative
exponents, reversed keys, nested unknown values and buffer growth.

50da18b..50da24d select the platform, copy the eight little-endian
BLAKE3 IV words twice, zero the buffer, counter, length and flags, then
pass the compact bytes to update and request a 32-byte result. The slots
and referenced addresses are in records.json. The policy has no vote
height prefix. Both [signer sets](../RE-012-node115-gossip-signer-quorum/)
consume that result. Calls 50da29e and 50da2c0 reach 1506e40 and 1507680.
A false return goes directly to the respective string at 91c2d9 or
91c2ef. The second scan requires first-list success. Both must pass
before typed decoding.

50da3f6 decodes the indexed envelope through 4d51ec0. The field table at
64b0998 contains `hyperliquid_index` and `c`. The map arm calls 57d3a40
at 4e26f2b. Its variant table at 64b0a28 has `NodeArtifact` in position
three counting from zero. 57c3fdc calls 4d518c0 with table 64aa878,
which names `vts`, `hf`, `oqf`. Both 4e28be0 (map) and 4e249e0
(sequence) are reached. The outer result tag must be 5 at 50da44d.
The optional index comparison uses 50da4dd and 50da4f8.

The typed node output contains an optional double at +0/+8, the map at
+10, the required double at +30 and the index at +38. Present `oqf`
sets the first word to one. Missing or null leaves it zero. The second
word is excluded from those comparisons. Changing the `hf` comparison
at 4e28dd0 makes a valid object fail. Changing the `oqf` comparison
at 4e28db8 makes it lose its optional value. The [map gate](../RE-012-node115-gossip-map-quorum/)
consumes the required `hf` field. These findings explain the two words
previously left out of the Rust snapshot. This work leaves the purpose
of `oqf` elsewhere open.

The `vts` object and pair list reach 59853c0 and 59be8f0 through
4dab700. Both reject equal decoded keys with the literal at 9385ec,
even if the input spellings differ. At 4ef71b0 the string parser strips
an optional lowercase `0x` and checks exactly 40 bytes. At 2eabce0,
mask 100002600 skips space, tab, CR and LF. Only complete hex pairs
are stored. The callers zero their 20-byte destinations. The tests
include mixed case, missing digits, invalid prefixes, whitespace,
odd counts after filtering, and up to 64 reversed rows.

## Method and limits

[auth.py](auth.py) runs from the first instruction of 50da0e0 through
return using the #115 interpreter and selected artificial inputs.
[payload.py](payload.py) constructs the in-memory JSON values, including
the iterated entries and an unused empty secondary table. The underlying
interpreter stops on unhandled instructions. The JSON double formatter
and the index error path stopped at packed arithmetic and PINSRW.
[decimal_ops.py](decimal_ops.py) models only the missing instructions
in 5d0e58b..5d0e60a and at 1689495. [evidence.py](evidence.py)
checks reached instruction lengths against Capstone and compares
one-byte perturbations without changing the file. Its visited count
includes helpers and set construction. It provides no coverage denominator.

The harness checks the unkeyed context, delegates hashing to the cached
independent blake3 crate and checks the exact message at each recovery.
See [vote digest](../RE-012-node115-gossip-vote-hash/) for the digest
helper relationships. The recovered public addresses are outcomes
at the curve boundary. A successful signature from a real listed key
is outside this test. Allocation, byte primitives, clock, log reporting
and error construction have modeled boundaries. Generic parse errors
compare rejection only. Signature, duplicate and index errors compare
text. A repeated identical JSON key is assumed to replace its previous
value without moving its slot. The entry point starts with parsed values,
so that raw spelling behavior and arbitrary decimal parsing remain open.
No normalization masks, compiled-byte comparisons, progress edits,
exhaustive helper, data, relocation or whole-node closure are claimed.
The repository-wide run and subsequent focused checks are in the log.

## Reproduce

Use the pinned source tree and cached dependencies on Linux x86-64.
From the root with two fresh release target directories run

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-signed-artifact
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
bash "$p/reference.sh" "$d"
python3 -B "$p/evidence.py" "$d/signed-reference"
for n in 21 22; do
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

The next boundary is the outer JSON input to 5258780 at 50d9a1f.
Which fields supply the two vectors and the payload, and what forms
of signature are accepted there?

