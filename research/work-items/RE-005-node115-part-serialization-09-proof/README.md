# RE-005 #3907 — attachment row capacity on Linux x86-64 #115

Static target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-serialization-09. Tested tree based on
`486bfa41291ce1178f676f4a7c077e604b10846a` plus the accompanying patch.
The single library unit in src/node115-attachment-reader uses std and the
locked local node115-u64-reader-state for both counts and lengths.

## Observations

The prior RE-005-node115-clientblocks-attachment-budget packet identifies
the cap. RE-005-i3929-serialization-ownership-vector-drop follows the growth
wrapper for cleanup. RE-005-node115-attachment-reader-state excludes capacity.
Here we follow the successful growth request one call deeper and test the
observable returned row capacity in the actual reader.

At 0x4fbaec1/ed0 the caller selects 0x4e04e90 and calls 0x5824840.
After the full checked 40*N charge in limited mode, 0x58248c7 selects
min(N,0x6666) unsigned. Zero skips allocation. Otherwise the byte request
is 8*capacity times five. The stack triple starts with capacity, pointer
and initialized length. Callback failure branches at 0x58249a4 before
the length comparison. Unequal length and capacity skip growth at
0x58249cb. Equality takes the relocated call via 0x64e5028, then rejoins
0x5824920 for the pending row store and length increment. On success
0x5824a02/06 copies capacity to result+8 separately from length at +24.

The wrapper at 0x5962770 doubles capacity and selects four when the
double is below five. It passes this count in RCX, 8 in R8 and 40 in R9
to 0x5963650. MUL and SETO together with the unsigned comparison against
2^63 minus R8 reject overflow or an oversized product. For a full
nonempty vector here, R8 < 17 and R8 <= product, so 0x59636ab takes
0x59636c5. The old pointer and new byte size reach the call via
0x64df588 to 0x635a7a0. A nonnull return leads to status zero and
the wrapper stores the new pointer and capacity at 0x59627b5/b9.

## Inference and controls

Thus row 26,215 requests 52,428 slots (2,097,120 native bytes) and
row 52,429 requests 104,856. The Rust patch reserves the capped count
after budget checks and uses Vec push growth on Rust 1.95.0. The new
integration test checks seven counts, every ID index, zero blobs,
exact charge and suffix. A missing final length on row 26,215 consumes
all input and leaves charge 1,048,608. This control checks reader state,
without observing allocations on the failure path. The static verifier
also rejects a flipped low bit in the decoded default-capacity immediate.

## Evidence

Change types: non-ui

Test results: From repository root on Boat Linux AMD64 with Capstone
5.0.7 and pyelftools 0.32, run the following commands.

```sh
p=research/work-items/RE-005-node115-part-serialization-09-proof
s=src/node115-attachment-reader
make doctor
make verify
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$s/Cargo.toml"
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: For base.log the new test alone was added to
`9bb25687dd3dbc774a2d3ac010f348e82793d54c` and run with
`cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-attachment-reader/Cargo.toml --test capacity`.
The base returned 32,768 instead of 26,214. Both crate trees were
unchanged between that revision and the tested parent.

Runtime logs: base.log preserves the failure. offline.log includes actual
FDE ranges, full body hashes, selected raw instructions, edges, mutation
and debug tests. release.log covers optimized tests. Seven passed in each
profile. The verifier checks instruction boundaries and selected CFG edges.
Only independent Rust ran. No target execution, compiler identity, byte
registration, whole-codec or gate claim. Assumes successful allocation,
valid reader modes and representable sizes. Vec growth is toolchain specific.
The source Arc slice makes rows larger than the native 40 bytes, so equal
slot counts can consume more memory, including on short inputs. Allocator
internals, OOM and unwind equivalence remain open.
