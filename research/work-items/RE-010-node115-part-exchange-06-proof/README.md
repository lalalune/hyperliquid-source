# RE-010 #3919 • exchange 06 • funding premium output writes

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `d0a4de5db029a7251ec979bad9e68344ea847f73` plus this change.
New code is independently authored, MIT.

## Scope and prior evidence

The single no_std lib.rs uses alloc BTreeMap/BTreeSet without external crates.
Its product and impact walk feed premium, which ends at Option. The existing
tests/contract.rs checks those layers including reference-vectors.txt. The
exchange crate reexports this library. RE-006-node115-funding-premium-source
excluded the output layout. RE-014-funding-premium-115 and
RE-014-funding-collect-115 identified the producer and consumers. This adds
the reusable output operation premium_into in output.rs and tests/output.rs,
checking the actual Rust walk through the result stores on reused buffers.

## Observations

The verifier checks five .eh_frame PC-relative start/range pairs against the
focused index rows and decodes the producer and three caller FDEs to their
ends, checking direct branch destinations. Addresses are ELF VAs.
At 0x44d9119 the zero-reference path selects offset 8. Both the fast path
and returning slow path clear ecx before the shared store. The two calls at
0x44d91ec and 0x44d9201 target 0x46a6370. The first result passes through
r15 and the second through rax. Either zero branches to the offset-8 write
with rcx zero. Success stores xmm0 bits and r15 at offsets 0 and 8, selects
16 and copies rax into rcx. The common 0x44d946c store uses [rdi+r12],
then rax receives rdi.

The RELATIVE relocation at 0x64e5f70 resolves to 0x44d9060. At all three
calls in offline.txt the caller tests output+8 and takes the saved oracle on
zero, otherwise taking output+0. Thus a numerical premium of zero can still
be present. No absent payload should be consumed.

## Evidence

Change types: non-ui

Test results: Six integration tests passed in each profile on Linux AMD64.
Python 3.12.3 with pyelftools and Capstone 5.0.7. Commands from repo root

```sh
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/p06/target"
p=research/work-items/RE-010-node115-part-exchange-06-proof
s=src/node115-funding-premium
make doctor
make verify
cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --locked --offline --release --manifest-path "$s/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path "$s/Cargo.toml" -- -D warnings
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
python3 "$p/verify.py" >work/p06/replay
cmp "$p/offline.txt" work/p06/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Target 70 at single levels 10 and 14 with eight units
each gives impacts 10 and 14 by integer partial fill. Decimals 6 give
scale 1. The midpoint 12 gives exact -0.25 and +0 for oracles 16 and 12.
The verifier combines these hand-derived inputs with decoded store offsets
and compares all 15 words from the release test. Two in-memory instruction
mutations change offset 8 to 16 after digest validation. The first corrupts
the oracle case and the second corrupts both impact misses.

Runtime logs: offline.txt records static comparisons and negative controls.
rust.txt contains selected raw Rust test lines. No captured execution.

## Limits

This models final words in initialized storage under the prior logical book
and returning-helper assumptions. Unchanged storage on Fault is a safe API
choice. Native panic effects, intermediate write ordering, ABI compatibility,
compiler byte identity and caller integration remain outside this result.
No new byte window or gate is proposed. Full repository suite deferred to integration.

An initial lib.rs export failed make verify with
`Packet file digest mismatch: src/node115-funding-premium/lib.rs`.
RE-006 pins both lib.rs and Cargo.toml. Restored the exact original file
and compiled output.rs as a separate module through the integration test
using the real crate dependency. It is available for source inclusion by a
consumer with that dependency. A crate-root export requires coordinated
handling of the earlier manifest and remains open.
