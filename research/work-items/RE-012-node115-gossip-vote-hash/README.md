# RE-012 · What message does gossip authenticate at startup?

Component `node-runtime`, Linux x86-64 node #115. All addresses are linked
ELF virtual addresses in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The worktree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The previous handler was present in the working tree. The comparison logs
identify the actual source file and library used for each run.

## Evidence

Change types: non-ui

Proof of change: The [startup receiver](../../../src/node-runtime/src/connections/startup.rs)
supplies the exact vote message to both signature gates and to the map
gate. The [vote handlers](../../../src/action-dispatch/src/digest_vote.rs)
now share that hash. The same [comparison](compare.rs) matched 0 of 13
BLAKE3 digests [before](before.txt) and 13 of 13 [after](after.txt).
All 13 recovered public addresses changed. The handler tests explicitly
reject the previous addresses, which would otherwise change the signer
used for membership checks.

Test results: The [log](validation.txt) includes the initial three tracker
failures, the corrected [two-parity inputs](votes.tsv), and successful
offline runs of the runtime, application, handler, hash and utility tests.
Each of two release builds matched 5,140 independent vote tuples, 880
admission cases and 824 worker and error cases. Catalogue checks initially
encountered unrelated calendar evidence drift. The catalogue check and all
17 catalogue and census tests passed on retry. No full-suite pass is claimed.

Runtime logs: [Validation](validation.txt), [instructions and controls](records.json),
[before](before.txt), [after](after.txt) and [public recovery vectors](vectors.tsv).
The only runtime work used rebuilt Rust, public recovery fixtures, loopback
and synthetic checkpoints. No secret keys or captured node execution.

## Observations

* The [admission projection](../RE-012-node115-gossip-state-admission/)
  traces both layouts from the decoded response. At 2ad87fc the pair
  at stack +350 reaches 38d2920. Its 32 output bytes at +100 are copied
  to +350 for 2ad8842, then reused at +100 by 2ad8864. The map call
  through 64e7370 enters 56471b0 and calls the same hash at 5647226.
  Its output at +148 reaches 56472e4. Both tuples use height and the
  first hash. The linked state digest is computed separately at 2ad8dc1.
* 283ad61 and 294fe21 call 38d2920 and 38d2b00. The [earlier handler
  evidence](../RE-010-node115-digest-votes/) provides the MessagePack
  writer and recovery sites. Both helpers call 41d4610. It writes an
  array of two, unsigned height using the shortest representation and
  a str8 of 66 bytes containing 0x and 64 lowercase digits.
* The IV at 457ae0 is shared by SHA-256 and BLAKE3. The discriminating
  evidence is the complete sequence of 18 initialization stores, the
  platform call via 64df488, and update and finalize via 64df510 and
  64df518. The stores match the [ABCI path](../RE-009-node115-abci-blake3-root/)
  at 41c52d8 relative to the context address. Negative offsets in
  records.json are scratch stores. The 64-byte buffer and counter are
  cleared, both copies of the IV are initialized, the platform byte
  comes from 160bee0 and the mode flags are zero. The update receives
  the serializer's vector pointer and length. The same 160b3a0 and
  160bcd0 routines handle chunking and the root compression in all
  three paths. This supersedes the SHA-256 interpretation for these
  two vote helpers. The old fixtures and their original results remain
  intact as negative controls.

## Implementation and comparison

[compute_vote_digest](../../../src/node115-abci-blake3/src/lib.rs) uses
a bounded 78-byte buffer and the existing leaf-string encoder. The
reference uses rmp-serde and the independent blake3 1.8.5 crate. It
tests 20 heights at unsigned width boundaries and the extremes, each
with a zero digest and 256 individual bit changes. Each tuple is also
checked against a changed height and against a lone leaf. The harness
compares the message in every callback reached by the prior two
admission and join probes. The [public fixtures](vectors.py) keep
the original r = s = 1 and use both parities for the tracker. The
[tracker inputs](../RE-010-node115-digest-tracker/) and [recovery
math](../RE-010-node115-withdrawal-signatures/) are reused directly.

## Reproduce

From the repository root on Linux x86-64 with Python, Capstone, Nettle,
Rust 1.95 and the pinned crates already cached, run the following commands.
Use fresh build directories for the two release builds.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-vote-hash
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/vote.py"
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
for n in 13 14; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
export CARGO_TARGET_DIR="$PWD/$d/target"
for c in action-dispatch node115-abci-blake3 l1-shared node-runtime; do
    cargo +1.95.0 test --offline --locked --manifest-path "src/$c/Cargo.toml"
done
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
cargo +1.95.0 build --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib
rustc +1.95.0 --edition=2021 --extern action_dispatch="$d/target/debug/libaction_dispatch.rlib" \
    -L dependency="$d/target/debug/deps" "$p/compare.rs" -o "$d/current-vote"
"$d/current-vote" | cmp - <(tail -n +3 "$p/after.txt")
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The static comparison retains selected instructions in complete FDE
boundaries, with 16 altered immediates or displacements rejected. It
compares the logical context stores relative to the base and preserves
the raw bytes. No machine-code mask, new byte window, identity or
progress gate is requested. Compiler layout, allocation, unwind edges,
the complete application and whole-ELF closure remain open. Which
recovered signers count at 1506e40 and 1507680 and how many are needed?
