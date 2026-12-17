# RE-002 · MessagePack extension reader for nonzero bytes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and results

The [probe](probe/src/main.rs) instantiates two visitors through
rmp-serde's extension interface. Of 127 .text FDEs with 291 bytes,
three qualify for the nonzero u8 method. Three different FDEs qualify
for the nonzero u32 method. Both searches use the target for selection.
[Comparison details](comparison.json) preserve the full score lists,
the incorrect-width comparisons, prior observations and destinations.

| Extension reader | Evidence | Caller |
|---|---|---|
| `0x17f8fd0` | HSE2 101 | `0x17db620` |
| `0x2f7d3e0` | HSE2 485 | `0x2f464c0` |
| `0x47d06a0` | additional FDE | `0x47cfb20` |

The two previous same-extent candidates had a differing branch opcode
at offset 89. The new output matches 265 of 291 raw bytes for each,
up from 264. It also matches 265 raw bytes for the additional FDE.
Together they match 795 of 873 bytes directly. All 789 bytes outside
the 21 compiler fields agree. All four-byte operands remain the
unaltered zeros emitted by Rust 1.95.0. There is no linked match.

## Separate checks

Each 819-byte caller invokes its reader at operand 690, references
the same short-read descriptor three times and names “tuple struct
MaxLeverage with 1 element”. A local direct MaxLeverage newtype probe
yielded only 729 bytes for its caller. The caller remains a native
witness. No caller bytes are claimed.

In each reader, both the method and its 115-byte byte visitor refer
to one Expected table. The compiler table and target agree on the
formatter for “a nonzero u8”. The u32 controls instead use “a nonzero
u32”. The full visitor, display helpers and error constructor match
their associated compiler symbols outside their own relocations.
The short-read descriptor and invalid-value format string agree
separately. These checks add no helper or control credit.

## Replay

The [offline log](offline.log) records two isolated, locked builds.
[Serde](SERDE-LICENSE-MIT) and [rmp-serde](RMP-SERDE-LICENSE-MIT)
retain their upstream licenses. The verifier rejects 789 individual
corruptions, 21 missing operands, six shifted extents and six incorrect
widths. No binary runs.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-nonzero-byte-ext
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
for i in 1 2
do
  cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu \
    --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" \
    --manifest-path "$p/probe/Cargo.toml" --target-dir "$tmp/build-$i" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/x86_64-unknown-linux-gnu/release/deps"
done
```
