# RE-002 · Linked rmp-serde switch tables on node #115

The Linux x86-64 node #115 ELF has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The unmodified rmp-serde 1.3.0 and rmp 0.8.14 sources in four locked
Rust workspaces reproduce **1,000,580 bytes of disjoint read-only data**
and all 11,928 bytes of the associated PC-relative instruction fields.
The initial evidence checked the range and membership of dispatch arms
or the relocation-qualified function. This comparison uses the compiler's
original section lengths and PC32 records to predict the actual contents.

## Results

| Source object layout, in four-byte cells | Functions | Switch tables |
| --- | ---: | ---: |
| 225 and 18 | 867 | 1,734 |
| 33 | 1,176 | 1,176 |
| 33 followed by five groups of 4 | 10 | 60 |
| 33 followed by five groups of 6 | 2 | 12 |
| Total | 2,055 | 2,982 |

The [per-function rows](placements.tsv) give the virtual addresses, individual
section hashes, offsets into the [table archive](linked-tables.bin), and
offsets and addends of each [instruction operand](text-operands.bin).
The order within each archive is by original function address. The four
source comparisons are [any_inner](../RE-002-node115-rmp-serde-any-inner-census/README.md),
[any_num](../RE-002-node115-rmp-serde-any-num-census/README.md),
[standard visitors](../RE-002-node115-rmp-serde-std-visitors-census/README.md)
and [JSON and MessagePack](../RE-002-node115-rmp-serde-json-monomorph-census/README.md).
The original 2,055 FDEs have 46,407 further relocation fields. Their
callee and data placements remain open. These results add zero whole
functions to the registry. They also leave the original raw comparison
intact, including the 11,897 positions that change when these table
references are resolved.

## Placement

The verifier authenticates the binary and matches each Rust function's
source body hash, relocation offsets, types, addends and exact FDE extent.
Every table section consists entirely of zero-filled PC32 fields associated
with that function. A section is located by searching aligned read-only
data, independently of the target instruction displacements or old table
address claims. At a possible table address P, the first signed word plus
P must equal the function address S plus the first compiler addend. Every
cell at byte offset i is then reconstructed as S plus its own addend minus
P minus i. Each section has exactly one complete match. The script checks
that no two extents overlap.

For each subtable, its base is determined by the compiler's text relocation
addend and the four-byte instruction field width. All 250,145 cells resolve
to instruction boundaries decoded from the corresponding unlinked function.
This includes the second 18-cell table immediately after each 225-cell
dispatch. The instruction displacements computed using those bases match
without masking. Moving either each source section or each operand destination
by four bytes fails the comparison. Uniqueness is within this image and
the compiled variants, with no claim about the application's original type
parameters or execution paths.

## Offline replay

Use Linux x86-64, Cargo and rustc 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep the source harnesses at the repository paths
and the locked crates cached. The [rmp](RMP-LICENSE) and
[rmp-serde](RMP-SERDE-LICENSE) notices apply to the upstream material.
Other harness inputs and licenses are listed in the linked censuses.

```sh
p=research/work-items/RE-002-node115-rmp-tables-link
export CARGO_TARGET_DIR="$PWD/work/rmp/build" RUSTFLAGS="-C save-temps"
for stem in any-inner any-num std-visitors json-monomorph
do
    input="research/work-items/RE-002-node115-rmp-serde-$stem-census"
    cargo +1.95.0 build -j3 --manifest-path "$input/harness/Cargo.toml" --release --target x86_64-unknown-linux-gnu --offline --locked
done
python3 -B "$p/rebuild.py" "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The fresh builds produced 100 source templates. Two object-backed replays
returned these hashes. Neither the captured node nor the linked harness was run.

```text
2ccb278b1eceaa87c4daf01adf1197a9bd597d015f45e2d1c84f64f48a5e8930 linked-tables.bin
b3dc0c78e0920da7340a49082f250d3741f9e81e41de674cb7b22c84a46a3f74 text-operands.bin
f6f8019b8481004633e8e0c3649f71e4a59ef34fad56f6c215261e60a998fac0 placements.tsv
7639ef3a17fffd6b240b473ebcf5f4d914a21c80b863705b4e697b954cb73f3b summary.json
```
