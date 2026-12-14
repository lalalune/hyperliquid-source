# RE-012 · What bytes does a signed gossip policy put in the cache?

Component `node-runtime`, Linux x86-64 node #115. Addresses refer to
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base commit and hashes of working files are in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: The [update path](../../../src/node-runtime/src/artifact/update.rs)
now retains the authenticated upload for the [cache encoder](../../../src/node-runtime/src/artifact/signed/envelope.rs).
The [verification code](../../../src/node-runtime/src/artifact/signed.rs)
borrows the ordered value to keep its signed fields intact through the save.
[Cache tests](../../../src/node-runtime/tests/gossip_artifact_cache.rs)
exercise cold startup, save and subsequent cache-only startup.

Test results: Each of two release builds matched the exact cache bytes in
136 round trips and the startup decision on 489 further reads. All 476
proper prefixes of the representative file failed before recovery. Four
storage faults produced the expected operation order. Fourteen single-byte
changes to interpreted instructions altered output bytes or the read outcome.
The debug run passed 111 runtime tests and 26 selected application tests.
The repository-wide run had failures. The log identifies the test files and
records the subsequent focused checks, including a catalogue test that read
an incomplete JSON registry and passed on rerun.

Runtime logs: [Commands and output](validation.txt), [ELF records](records.json),
[downloads, saves, compact payloads and recoveries](cases.tsv),
[read results](reads.tsv). All data and storage responses are synthetic.
Only rebuilt code ran natively. No captured executable, public networking,
private keys or chain operations were used.

## How the cache is produced

5942c2f and 4e4cec6 both reach 50de520. The first follows a successful
startup download and the second a successful update. See the
[retry and publication evidence](../RE-012-node115-gossip-artifact-retry/).
[cache.py](cache.py) extends the [envelope interpreter](../RE-012-node115-gossip-artifact-envelope/).
It passes the retained 120-byte signed value to the writer with an
absolute synthetic path ending in `hyperliquid_data/node_artifact_2.json`.

The formatter takes the two bytes at 91b3c4. The outer braces are stored
at 50de6f6 and 50de915, with a newline before the last brace and none
after. Stores at 50de750, 50de7b1 and 50de81c separate names and values
with a colon and one space. The fields at 91c305 are hvs, a and b. The
first value uses 50a44d0. The last two use 50472b0. The inner row at
53d7610 serializes r, s and v. The first two reach 50995f0 and the last
reaches 5091bf0. The scalar text starts with 0x and uses minimal lowercase
hex digits, including a single digit for zero. All lengths from 1 through
64 digits are covered along with high and low zero limbs. Extras in the
outer wrapper disappear. Unknown fields inside hvs survive in stored
order, including nested objects. Signatures cover the compact hvs bytes.

The directory operation at 50de949 precedes the write at 50de963.
A directory error prevents the write. Both errors propagate to the
caller. The write callback observes the exact byte slice, filename and
location at 649dcb0 (node/src/artifact.rs, line 77, column 31). This
comparison ends at the file utility calls. It excludes temporary file
creation, replacement, alternative extensions and special paths.

## How the cache is read

4ec727a reaches 50db530. The existence check at 50db55f precedes
the read at 50db6f8. A missing file skips the read. On the JSON path
50db75e invokes 5258780. Startup then calls 50da0e0 without an announced
index. [roundtrip.py](roundtrip.py) compares compact bytes, reference
BLAKE3 digests and recovery traces after reading the saved bytes.
The Rust test also checks that the voter policy is unchanged.

Of the 489 other reads, 484 fail to produce an envelope, one fails
the first signer list, one fails payload decoding and three reach a
policy. The changed index case uses injected recovery outcomes fixed by
signature row. It checks the absence of a separate index constraint.
An actual signature on the original digest would need to authenticate
the new digest. The [signed value evidence](../RE-012-node115-gossip-signed-artifact/)
documents the hashing and cryptographic boundaries.

The first run of the existence-branch mutation failed in the harness
because the error callback was selected from the requested storage fault.
Selecting from the observed IO trace also covers a changed branch on a
present file. The original failure is retained in the log. Controls
modify the interpreter's private instruction view and leave the ELF intact.
Instruction counts describe visited addresses across the modeled paths.
There is no normalization, compiled-byte identity, complete data, helper,
relocation or whole-ELF comparison, or progress gate change.

## Reproduce

Run from the repository root on Linux x86-64 with pinned cached dependencies
and fresh release targets. The reference program uses the separate BLAKE3
implementation built by the checkpoint vectors crate.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-artifact-cache
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
bash research/work-items/RE-012-node115-gossip-signed-artifact/reference.sh "$d"
python3 -B "$p/verify.py" "$d/signed-reference"
for n in 27 28; do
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
