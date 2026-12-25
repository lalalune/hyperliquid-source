# RE-012 #3927 | Cold quorum worker and the two buffer spills

Component `node-runtime`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`, with the relevant runtime
and model inputs unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The bounded questions are how a cold quorum releases a snapshot to the
caller and why two previously rebuilt function bodies differ. Both
comparisons remain unmatched. No gate or registered byte credit.

## Evidence

Addresses are linked ELF VAs with exclusive ends. [compare.py](compare.py)
checks the target digest, FDE pointers and ranges, LSDA bytes, call sites,
panic locations, two signer slots and mismatch template. [comparison.json](comparison.json)
contains both complete compiler bodies, fields, hashes, observed destinations,
raw difference offsets and the four stack accesses in each image.

| Range | FDE | LSDA | Incoming E8 sites |
| --- | --- | --- | --- |
| 0x5444cb0..0x5444f9a | 0x1350084 | 0x3a8b84 | 0x565d042, 0x5662d10 |
| 0x59ed8f0..0x59edc46 | 0x13a0074 | 0x3e2b30 | 0x4fc9b21, 0x4fc9f3a |

Both paths load a byte through capture +8 before adding 0x450 to the
state pointer at +16. The calls at 0x5444cdf and 0x59ed94a select
[the shared capture worker](../RE-012-node115-quorum-worker-5484670/).
The two 16-byte comparisons at 0x5444d7a and 0x5444d7e and the corresponding
0x59ed9e3 and 0x59ed9e7 compare the computed L1 hash with record +0x30.
Failure reaches the assertion at node/src/node.rs line 1023 column 21.
On success 0x5444d9e and 0x59eda06 reload the height at inner state +0x28.
Both callers construct the same height and record-hash tuple for 0x38d2920.
The [vote reconstruction](../RE-012-node115-gossip-vote-hash/) identifies
that digest as BLAKE3 over a MessagePack pair and supersedes the early
SHA-256 inference in the [initial probe](../RE-012-node115-cold-quorum-closure/).

0x5444e00 and 0x59eda66 call through 0x64e0ad0 to 0x1506e40. Only a
true result reaches 0x5444e22 or 0x59eda86 through 0x64e0af0 to 0x1507680.
Both calls see the same digest. Either false path stores 0x3d, the
[L1HashNoQuorum error](../RE-012-node115-gossip-error-ownership/error.rs),
and enters unwrap failure at node.rs line 1030 column 22. The success
paths test the shared [mode cell](../RE-001-node115-foundation-build-mode/)
at 0x64f01d8 and publish two buffers, the word at computed +0x30 and the
root at computed +0x60. The 0x5444f5b and 0x59edc04 cleanups test the
auxiliary capacity before the first capacity and conditionally release
through 0x64df4a0.

## Implementation and comparison

[ColdQuorum::check_snapshot](../../../src/node-runtime/src/connections/cold_quorum.rs)
accepts the outputs of serialization and root capture. It computes the
linked digest using the existing ABCI routine, checks it before verifying
the two lists, then forces a caller-supplied lazy value. The
[StateVote list check](../../../src/node-runtime/src/connections/startup.rs)
is shared with peer admission. That path checks its lists before the linked
digest and returns errors. The cold worker panics as observed.
[Tests](../../../src/node-runtime/tests/cold_quorum.rs) cover the loader
handoff, three independent vote messages including both u64 endpoints,
pointer ownership, separate state and filename heights, one altered bit
in each of the 32 hash bytes, changed state and root, each list failure,
mode initialization and failure, and peer error precedence. The callbacks
stand in for external signature outcomes. The existing signer tests include
1,521 cases from [the signer packet](../RE-012-node115-gossip-signer-quorum/).

The **separate compiler probe** reuses the initial packet's MIT model
and [prior comparison](../RE-012-node115-quorum-jobs-565cfe0/census.json).
The reduced model keeps its opaque helpers and byte-array copy.
Passing the chain byte by value to an inlined worker moves the load ahead
of the state address calculation. Both builds reproduce all 12 changed
instruction bytes per caller. The CFI agrees outside the CIE, start and
LSDA pointers. The 28 and 40 LSDA bytes agree.

| VA | Raw equal | Equal outside 4-byte RELA fields | Residual after checked TLS relaxation, prior → now |
| --- | --- | --- | --- |
| 0x5444cb0 | 658/746 | 650/654 | 16 → 4 |
| 0x59ed8f0 | 760/854 | 740/746 | 16 → 4 |

The fields are the object's actual PC32, PLT32, GOTPCREL and GOTTPOFF
operands. Worker offsets 24 and 25 additionally change under the
seven-byte TLS relaxation from 48 8b 05 plus a displacement to 48 c7 c0
plus -0x488. The diagnostic verifies that form separately. It excludes
the three opcode bytes only in the TLS-aware count. Neither comparison
masks stack accesses. Capstone finds two 16-byte MOVAPS stores followed by
two reloads, using rsp+0xa0 then rsp+0xb0 in the target and the opposite
order in the object. Their displacement offsets are 86, 104, 415 and 432
or 132, 150, 452 and 471. No further explicit RSP-relative operands
overlap these slots. Single-byte mutations at all 654 and 743 positions
outside diagnostic fields change the residual signature. Disabling stack
coloring produced 776 and 887 bytes. Disabling stack slot sharing left
four differences each. Reversing local register assignment left 22 each.

## Reproduce

From the repository root with cached locked inputs, Rust 1.95.0 and the
Linux target installed. The [offline log](offline.log) records an Apple
Silicon host, Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7.
Use a fresh output directory. Build commands cross-compile the model
with four CGUs, checked overflow, opt-level 3, ThinLTO and linker=true.
[deps.sh](deps.sh) compiles the vendored Rust allocator bindings for
unlinked objects. No native jemalloc library or linked node is produced.
[build.sh](build.sh) retains the worker by address. For the three extra
diagnostics, add respectively `-Cllvm-args=-no-stack-coloring`,
`-Cllvm-args=-no-stack-slot-sharing` or
`-Cllvm-args=-greedy-reverse-local-assignment` to its final rustc invocation.

```sh
d=research/work-items/RE-012-i3927-pair23-A-gossip
o="$PWD/work/quorum-pair23"
mkdir "$o"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
bash "$d/deps.sh" "$o/deps"
bash "$d/build.sh" "$o/sel" "$o/deps"
bash "$d/build.sh" "$o/sel2" "$o/deps"
python3 -B "$d/compare.py" --builds "$o/sel" "$o/sel2"
python3 -B "$d/compare.py"
CARGO_TARGET_DIR="$o/reference" cargo +1.95.0 build --locked --offline -j1 --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
rustc +1.95.0 --edition=2024 -L dependency="$o/reference/debug/deps" --extern blake3="$(echo "$o"/reference/debug/deps/libblake3-*.rlib)" -o "$o/votes" "$d/votes.rs"
"$o/votes"
export CARGO_TARGET_DIR="$o/target"
cargo +1.95.0 check --locked --offline -j1 --target x86_64-unknown-linux-gnu --manifest-path src/node-runtime/Cargo.toml --test cold_quorum --test gossip_signatures
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/node-runtime/Cargo.toml --test cold_quorum --test gossip_signatures
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
```

The runtime checks used an isolated copy with dependency and test include
paths resolved back to the checkout. The first attempt lacked the sibling
node115-replay-completed-payload path. Restoring that path in the isolated
directory let the Linux check and eight host tests pass. The source hashes
in offline.log identify the proposed files. The two-build command takes
`--write` to regenerate the comparison. No captured node, visor, secrets,
network, chain actions or hosted checks were used.

## Results and limitations

Two full extents, zero raw matches, zero relocation-qualified matches.
The probe measures the modeled closure only. The runtime tests exercise
the functional implementation on synthetic inputs. They leave the Rayon
scheduler, original state capture and file codec, concrete mode initializer,
panic formatting, allocator and helper identity, indirect callees and
whole-node linking open. No full component denominator or progress update.
Next isolate the spill allocation order using the concrete 128-byte capture
result instead of the modeled compute helper.
