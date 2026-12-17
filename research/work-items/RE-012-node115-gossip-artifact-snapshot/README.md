# RE-012 · Which artifact supplies a gossip vote's signer policy?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All VAs refer to `artifacts/node/115/hl-node`. Base
`043140db1f03cf49f10d462436a5f385ad28abb3` and the working-tree hashes
in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: [GossipArtifacts](../../../src/node-runtime/src/artifact.rs)
loads and updates the local signer policy independently of the peer override
file. Its [state_quorum callback](../../../src/node-runtime/src/connections/quorum.rs)
snapshots the policy on receipt of the map form of a greeting. Signature
recovery runs after the guard has been released. A replacement published
during the first recovery changes only subsequent checks. The two
signature-list checks use the fixed chain tables.

Test results: Both release builds matched 616 pairs of map checks, including
248 pairs with a change in outcome. Each pair compares both recovery traces
and both decisions. All 103 runtime tests and 24 selected application tests
passed. The interpreter additionally checked 40 starts, 64 single-poll
iterations and 30 index comparisons. Each of eight altered operands
or branches changed a decision or which operations ran.

Runtime logs: [Offline log](validation.txt), [paired fixtures](cases.tsv),
[raw instructions, FDE extents, callbacks and outcomes](records.json).
No captured node execution, downloads, signing or chain activity. Only
synthetic inputs, local files and application loopback tests were used.
The operations called download, save, sleep and spawn in the records
are calls observed at interpreted boundaries, without those side effects.

## Observations

The loader at 4ec71b0 is reached through slot 64e7418. The two caller
sites 2aebdc7 and 2cb73e7 pass the chain byte. Chains 0 and 1 construct
an empty ring with zero fraction and index and skip updater creation.
The second word of the payload is uninitialized on this path. It is
recorded with the interpreter's register pattern and excluded from the
comparison. The first word is zero. Chains 2 and 3 select the cache
key at 649dbf8 and call 50da0e0 on a decoded cache hit. On a miss the
attempt at 4ec749e uses the directory at 9188e2. 4ec7509 requests the
indexed value. The value reaches the same constructor on both paths.
The constructor at 567c260 writes a zero lock word at +6a8, 64 bytes at
+6b0, and the disabled tracking sentinel at +128. The allocation includes
the 16-byte reference count header. 4f2baf0 reaches 4fc1160 for the
initial index at +6e8. 4ec76c3 hands the reference, index and chain
to the updater thread on these two chains.

The updater loop at 4e4cbb0 compares announced and current indices at
4e4cccd. Equal and lower unsigned indices go straight to the five-second
wait. A higher index triggers 50d96c0. Its call to 50da0e0 passes a
present expected index, whereas the cache path passes an absent one.
After a successful decoder return the comparison at 50da4f8 rejects
an unequal index, with the formatting bytes at 43376d. These are two
separate decisions. A stale announcement does not construct an error.
On the tested success path the cache save precedes publication through
4f23720. 4fcc810 acquires exclusive access, drops the old map, writes
all 64 bytes at 4fcca2e..4fcca40 and releases at 4fcca4c. The writer
replaces the fraction and map together.

The [transfer trace](evidence.py) checks selected moves along one
startup path. The loader result moves from +168 to +1740, at +18 in
the 2cbbbe0 frame. The branch through 2cbbe47 and 2cbbe9f places the
pointer at +50. The copy at 2cbc044 puts it at +18 in the boxed
2b41b70 frame. On the arm through 2b41be9, 2b41c3b and 2b423db it
becomes +18 in the 2af45f0 frame. 2af4c86 advances past the reference
counts. The inner pointer at +40 in the 2ad7140 frame reaches RDX at
2ad8b7f. The roots selected by 5644fd0 occupy a different field.
The projection names its resume points and assumes intervening helpers
preserve the chosen live values. It does not model every async edge.

All three sites 2ad8ba5, 2cae3d6 and 5a67f14 carry a distinct relocated
location record for node/src/gossip_config.rs line 387, column 27.
Each passes its return buffer in R8 to 56471b0 through 64e7370. The
wrappers 29d0dd0 and 4f19600 reach 2a51460 and 4fc08b0. Both clone the
flat ring or tree under a shared guard. They copy the 56-byte payload
at +6b0, including the map at +6c0 and fraction at +6e0. The separate
index at +6e8 stays out of this check. See the
[map comparison](../RE-012-node115-gossip-map-quorum/) for the gate.

## Implementation and comparison

[driver.py](driver.py) supplies synthetic cache, verification, formatted
path and download results. [snapshot.py](snapshot.py) extends the local
map interpreter for the exact three LOCK XADD encodings and two byte
compare/exchanges used here. It checks the machine bytes first. There
is no concurrent target execution. Time, reporting, allocation and
signature recovery are boundaries. Both tracking arms are tested with
no contention, although the observed constructor disables tracking.

[compare.py](compare.py) publishes a source policy, calls the native
reader, performs a successful updater iteration and poisons the entire
old map storage before the first gate. A second read sees the new policy.
Inputs include wrapped rings through 64 rows, single-leaf trees through
11 rows, exact equality, the preceding binary64 value, both zeroes, NaN,
absent keys and signer mismatches. Rust's [test](../../../src/node-runtime/tests/gossip_artifact.rs)
publishes the replacement during recovery and rechecks the same peer.
The [application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
uses the chain-specific callback with the public verification context.
The controller replays 3,463,796 steps at 3,731 distinct instruction
addresses including fixture setup. Every visited instruction start and
size is checked against Capstone. The negative controls alter interpreter
reads only. Four substitute the adjacent index bits for the fraction,
two change index validation, one changes chain selection and one
reverses the stale-announcement test.

The Rust projection retains an index for update checks. It omits the
two unconsumed words and keeps the artifact parser and signature verifier
behind the verified-input boundary. Its additional comparison under the
write guard keeps overlapping callers monotonic. Only one native updater
was observed. The older generic ArtifactUpdater API accepts raw content
and reports rejected replacements to its caller. This packet covers the
separate early announcement decision and the node artifact used by gossip.

## Reproduce

Run from the root with Linux x86-64, the versions in validation.txt,
the offline dependencies and two fresh release target directories.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-artifact-snapshot
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/evidence.py"
for n in 19 20; do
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

The full test run and intervening concurrent packet mismatch are in the
log. No compiler byte match, masks, exhaustive helper, exception or
relocation closure, or progress gate is claimed. Startup I/O, validation
of cache and network envelopes, updater failures and lock contention
remain open. How does 50da0e0 authenticate and decode the indexed
node artifact before the index check?
