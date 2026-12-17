# RE-002. Hyper timeout errors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nine complete FDEs match 19/19 raw [compiler bytes](bodies.bin).
Four additional 13-byte functions match 36/52 raw bytes, with
36/36 equal outside their four unplaced PC32 fields. Each selected
STT_FUNC spans its full executable section. No target operands are
inserted into compiler output.

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 probe uses Hyper 0.14.32. Its Error and Display tables
identify two types with zero-sized receivers and alignment one.
The two KeepAliveTimedOut methods at offsets 48 and 72 return a
pointer to a TimedOut vtable in rdx and 1 in eax. The source
method references a TimedOut table in compiler unit 11 and cause
references the corresponding table in unit 02. Both sets of
receiver methods have compatible bytes. Their cross-references
distinguish the tables.

| KeepAliveTimedOut table | source FDE | TimedOut table | cause FDE | TimedOut table |
| --- | --- | --- | --- | --- |
| 0x6455b00 | 0x2e696d0 | 0x6455bf0 | 0x2e65f60 | 0x6455890 |
| 0x645b398 | 0x2e86af0 | 0x645b890 | 0x2e83010 | 0x645b038 |

The [replay](rebuild.py) verifies all seven method positions in
each of the six native Error tables and their paired Display
tables. It checks the full Debug and Display literals and the
default description. The 128-bit TypeId values differ in all
six cases. The [records](records.json) preserve these differences,
65 rejected pair comparisons and all thirteen prior Wave 20 A
rejections. The original Hyper version remains unresolved.

The nine raw entries consist of five three-byte methods returning
None and four one-byte provide methods. The raw total counts
0x2e85680 once despite use in both source and cause slots. The
two KeepAliveTimedOut source bodies are vendor methods. The
remaining eleven are core::error::Error methods. The replay
tests 568 single-bit changes across the 71 bytes. Only the 128
changes within PC32 fields pass the masked check. Removing each
field or changing any comparison length fails.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-timeout-errors
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/hyper-timeout-errors.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
