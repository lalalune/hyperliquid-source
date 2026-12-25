# RE-009 · #3923 · Named Exchange field 31, hyper_evm

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3ec973d625a1aced38545d4d46000651ed099323` plus the typed checkpoint core.
All addresses below are ELF virtual addresses. This is an offline,
non-UI interpretation of the target and a comparison against independent
Rust. All inputs are synthetic. No captured program, database, key material,
network request or chain execution is involved.

## Reproduce from the repository root

Use the matching artifact, the sibling
[typed checkpoint verifier](../RE-009-node115-abci-typed-checkpoint/verify.py),
the [compact HyperEvm interpreter](../RE-009-i11359-compact-hyper-evm/verify.py),
the RE-012 reader helpers and an offline Rust 1.95.0 dependency cache.
Compiler versions, source digests, the effective lockfile digest and actual
test counts are in [offline.log](offline.log). The isolated crate used the
upstream shlex lock resolution for its vendored source. This module adds
no package or dependency.

```sh
p=research/work-items/RE-009-node115-abci-hyper-checkpoint
m=src/node115-abci/src/state/named_checkpoint_typed/hyper
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check --edition 2024 --config skip_children=true "$m"/*.rs
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RUST_TEST_THREADS=1 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 test --locked --offline --quiet --manifest-path src/node115-abci/Cargo.toml --lib named_checkpoint_typed::hyper -- --show-output
cargo +1.95.0 test --release --locked --offline --quiet --manifest-path src/node115-abci/Cargo.toml --lib named_checkpoint_typed::hyper -- --show-output
```

The verifier compares the four RMP files and four TSV tables by default.
Its optional `--write` rewrites those eight generated fixture files.
[replay.tsv](replay.tsv) includes the two integration inputs, their named
encodings and a wrong-type control. The other cases and all input constructors
are in [verify.py](verify.py).

## What #115 reads and writes

The Exchange map visitor at 0x2fd7260 uses the relative jump table at
0x655820. Entry 31 selects 0x2fd88b9. At 0x2fd88d4 it calls 0x33b8530
with output at frame+0xb38. Each successful one-entry interpretation
compares those 0xbb8 bytes against the installed value at frame+0x56d8.
The field literals start at 0x9292b6. The reader reaches 0x3197450
for state and 0x315de10 for each block context.

The named wrapper at 0x3d33000, called at 0x3c15054, tail-jumps into
0x434af20. Its entire input is the reader's output plus its allocations.
The two larger Exchange writers call 0x5673ff0 at 0x5481281 and 0x5482231.
[layout.tsv](layout.tsv) retains the source operand bytes of all 15 fields
in both layouts. The state operand is the block hash map. The two larger
writers see that map at +0x1b20, the latest block at +0x1b40, and both
contexts at +0x1ec8 and +0x2278. Simply prefixing the narrow value with
the database width puts a header where the map should be. An early probe
with this layout failed at 0x4fb1a3e.

The verifier moves the 15 indicated fields into a 0x26d8-byte buffer.
It fills the unmodeled database and padding first with zero and then
with 0xa5. The runtime writers still emit the same empty `NoEvmDb`
variant. The sibling core supplies successful placeholders for other
Exchange fields. Only the span of field 31 counts. The three writes
are compared in full after both the positional and named reads. There
is no normalization of bytes inside that span. No live database or hash
accumulators are inferred from the marker.

## Block admission and transaction cache

The Reth115 block conversion through 0x4212c50 reaches 0x41d5d90 via
0x64e25a8. The header RLP path includes 0x1426dc0 and 0x1427910.
A stale seal fails before the body checks. With a correct seal the
target computes the ommer and ordered transaction roots at 0x432b940
and 0x43140f0, plus the applicable withdrawal root via 0x1439bc0.
The interpreted Keccak routines include 0x633a380 and 0x633a460.
No block check, RLP, trie or hash oracle is replaced by Rust output.
The synthetic Python builder uses independent RLP, Keccak and small
closed-form ordered tries to *supply inputs*.

For these blocks a positive height requires a zero state root. The
genesis path expects the empty trie for the state root and a present
empty-trie withdrawal root, even with the sampled nonempty withdrawal
body. The empty trie and ommer constants are at 0x457c40 and 0x457d80.
Nonempty ommers fail at 0x41d5f1b. Final success and failure pass
0x41d6075 and 0x41d5f85 respectively. [controls.tsv](controls.tsv)
distinguishes stale seals from correctly resealed invalid cases by
their input digest. The verifier checks whether the body path was reached.

[cache.tsv](cache.tsv) contains eight 32-byte transaction hashes read
from #115 memory with ready-state dword zero. The six body entries
have stride 0x150, starting at the vector pointer at latest+0x338.
The other two come from the small and big mempools, where a time
precedes the transaction at row+0x10. Offsets vary with the tag.
Both reader passes give identical bytes. The Rust tests compare all
eight to regenerated signed-envelope hashes. No cached value or wire
slice is retained by the owned Rust structure.

## Comparison and scope

The [Rust module](../../../src/node115-abci/src/state/named_checkpoint_typed/hyper/mod.rs)
implements the named shape, signed transactions, header seals and ordered
trie checks. It uses the existing MIT Keccak implementation in
`node115-nested-certificate-decision`. Header members include 15 required
and eight independently optional fields. Fixed-width binary integers
are big endian. Ordinary integer fields use MessagePack widths. A missing
legacy chain ID suppresses the named key. Explicit nil remains significant
for the destination, context block, optional transfer, withdrawals and mrb.

| Case | Positional bytes | Named bytes | Distinguishing observations |
| --- | ---: | ---: | --- |
| populated | 2632 | 3996 | All header options, EIP-1559 body, two withdrawals, small-context block and Legacy create, nonempty maps and transfer queues |
| alternate | 698 | 1274 | Minimal header, empty collections, no contextual block, opposite flags, absent mrb |
| envelopes | 2334 | 3573 | Protected Legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702 and unprotected Legacy create |
| genesis | 2248 | 3479 | Genesis override, long extraData, big-context EIP-7702, contextual block with present empty withdrawals |

Eight successful reader runs yield 24 matching field writes. The
11 controls cover six block failures, a wrong scalar, truncation,
two bad variants and one accepted over-wide integer that the writer
canonicalizes. The strict parent decoder compares the re-encoding to
the input. Rust additionally checks all 1274 proper prefixes of the
alternate case, malformed lengths, overflow, edited seals, reordered
transactions, body edits and successful typed mutations.

The inherited interpreter models allocator, libc, thread state and
one-entry reader boundaries. Packet-local instruction handling uses
the compact interpreter's SSE byte shuffles and destination-preserving
BSR-on-zero convention. The stack is 0x80000 bytes. The one-entry
reader fixture reserves 4096 bytes for key plus input. This bounds the
oracle cases, not the Rust parser. Large maps and trie sizes beyond the
sampled counts 0, 1, 2 and 6 have no parity claim. The isolated Rust
tests use test and release profiles. There is no compiled body, linker,
relocation, whole-file or two-build reproducibility claim.

The implementation deliberately accepts the canonical named format.
Positional inputs, aliases, missing-field defaults and native error text
are outside its contract. It checks block admission, without sender
recovery, receipt verification, cache provenance or EVM execution.
No whole checkpoint, component or milestone gate is requested. The next
question is how to combine this value with the three external database
accumulators consumed by the #115 raw root visitor.
