# RE-012 · Which downloaded bytes reach the gossip artifact verifier?

Component `node-runtime`, Linux x86-64 node #115. All addresses refer to
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
See [validation.txt](validation.txt) for revision and working-tree hashes.

## Evidence

Change types: non-ui

Proof of change: [GossipArtifact::from_signed_json](../../../src/node-runtime/src/artifact/signed/envelope.rs)
accepts a complete download, binds the signed value to the announced
index and supplies the verified signer map to the updater.
[The application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
checks the existing policy after a rejected download with the consensus
curve. The [raw fixture test](../../../src/node-runtime/tests/gossip_artifact_envelope.rs)
checks signature bytes and order, message digests, decisions and output
policy fields against the node #115 interpreter.

Test results: Both release builds matched 566 cases each. Of those, 7
failed UTF-8 conversion, 364 failed outer decoding, 77 failed list A,
32 failed list B, 4 failed typed decoding, one had duplicate decoded
keys, 16 had the wrong index and 65 succeeded. The inputs include
all 269 proper prefixes of a valid response. Twelve single-byte controls
changed behavior. Debug tests passed for 106 runtime cases and 25
application cases. The repository-wide run had failures. The log
records the full list and 89 passing tests in eight focused Python suites.

Runtime logs: [Offline commands, initial mismatch and final results](validation.txt),
[raw input and recovery traces](cases.tsv), [instructions, extents and
controls](records.json). All tests used synthetic bytes. No captured
node execution, signing, subprocess downloads, public network or chain
activity. The application suite uses local files and loopback tests.

## Caller and text conversion

The download call at 50d99c3 uses slot 64e0ed0 and the label
`download_signed_indexed_upload` at 91c2b0. Its callee 1535e50 calls
1561bb0. Both the first attempt and retry reach 1536720 through
64e0960. With a successful child status at 1536823 the code passes
the output buffer to 16815e0 through 64dfca8. The error tag one at
15368cd goes to 15368d7. The valid pointer and length pass to
150caf0 at 153694f. The helper trims both ends using the table reached
through 64dfc30. The caller copies the returned span to a new string.

The original projection started at 50d99e4 with unvalidated bytes.
It admitted a string containing byte ff in an ignored field. Rust
rejected this case (initial case 389). [verify.py](verify.py) preserves
that mismatch and its signature trace under `negative`. Interpreting
the earlier check rejects it before JSON access. The corrected comparison
also includes invalid UTF-8 sequences, short encodings and multibyte
whitespace. This explains why a JSON-only check was insufficient.

## Envelope and signatures

The input at 50d99e4 is now a string. 50d9a1f calls 5258780, which
installs the depth counter at 52587c2, calls 5264220 and checks the
tail. Fields `hvs`, `a` and `b` are recognized at 52643d4..5264406.
The object requires all three exactly once. Extra fields are skipped.
The sequence branch at 5264713 consumes the value first and then the
two lists. The value goes through 525aa20. The lists reach 525e990
then 58c4320. 5268380 reads signature fields `r`, `s`, `v` in
map or sequence form. The scalar reader goes through 525f7d0 and
4ef71b0 to 2eabce0, which also handles the address fields in the
[signed value](../RE-012-node115-gossip-signed-artifact/).

These scalars accept 1 through 64 bytes after an optional lowercase
`0x`. A raw count of odd parity gives the first digit an implicit
zero high nibble. Filtering of space, tab, CR and LF happens after that
decision. Only complete bytes are retained. At 52688b4 the decoded
count determines where bytes land in a zero-filled 32-byte word.
The copies and swaps place the least significant byte first. The
same applies to the second scalar. The last field is a numeric u8.
Values such as 255 pass this reader. Curve recovery is a later step.
The tests include reversed fields, lowercase and uppercase digits,
short inputs, maximum width, overlong scalars, integer scalars, escaped
keys, unknown fields and a structurally invalid second list.

50d9a6a..50d9aca copy all 120 bytes into the verifier input.
50d9ade marks the expected index present and 50d9ae3 supplies R13.
50d9ae6 calls 50da0e0. The compact signed input contains only the
value of `hvs`. For repeated names inside this value the last value
occupies the original slot. The hash seed checks vary four synthetic
thread seeds for both a repeated name and a larger object. Each
retains its bytes, digest, trace and decision across seeds.

## Comparison boundary

[envelope.py](envelope.py) resumes at 15368a7, then passes the trimmed
span to the caller fragment from 50d99e4. It interprets the actual
decoder, its 120-byte handoff and the common verifier up to 50d9af8
or stops before error construction at 50d9a32. IO, retry policy and
the intervening successful ownership transfers are outside the run.
No command produced by the target was run. The existing interpreter
could not decode FS memory references at 4e2fac0. The packet maps the
six seed loads, tests and increments onto initialized synthetic TLS.
Diagnostic line/column computation at 5c56920 is supplied directly
to avoid process CPU detection. Allocation, logging, error allocation
and crypto use the boundaries described in the signed-value packet.
The independent blake3 reference consumes the actual serializer output.

[inputs.py](inputs.py) records every consulted 65-byte row and supplies
a listed test outcome only for specific synthetic rows. The Rust tests
check every recovery argument. General decode errors compare the
rejection stage. There is no equivalence claim for detailed diagnostic
strings, allocator state, all JSON numbers, full instruction coverage
or listed-key cryptography. No compiled-byte credit or masks, helper,
relocation, data, whole-ELF or progress gate changes are claimed.

## Reproduce

From the root on Linux x86-64, use cached dependencies and fresh build
directories for the two release builds.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-artifact-envelope
a=research/work-items/RE-012-node115-gossip-signed-artifact
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
bash "$a/reference.sh" "$d"
python3 -B "$p/verify.py" "$d/signed-reference"
for n in 23 24; do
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

The next question is how the caller separates retryable failures from
invalid downloads before publication and cache persistence.

