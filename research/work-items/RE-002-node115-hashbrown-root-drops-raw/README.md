# RE-002. Core drop glue for an 88-byte root record and its Option

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two complete .text FDEs match all 51 [compiler bytes](bodies.bin)
with identical extents and no relocation fields. The [probe](rows.rs)
projects the measured sizes, alignment and field offsets of related
receivers, then lets rustc emit both drop functions. Credit is limited
to the compatible core::ptr::drop_in_place specializations. The trait
used to retain the compiler tables is local to the probe. The concrete
application types, original package identities and versions remain
unknown.

| Drop FDE | Descriptor | Size, alignment | Visitor | Constructor |
| --- | --- | --- | --- | --- |
| 0x4534de0..0x4534df5 | 0x648edf0 | 88, 8 | 0x44fe2f0 | 0x44fe290 |
| 0x38ff030..0x38ff04e | 0x646a9c0 | 88, 8 | 0x4514b70 | 0x45129b0 |

The [original constructors](../RE-002-node115-elf-root-constructors/)
pin the two descriptor tuples. The [five-field visitor](../RE-002-node115-elf-root-visitors/)
at 0x44fe2f0 visits receiver offsets 32, 80, 64, 72 and 0. Their
descriptors require sizes and alignments (32, 1), (4, 4), (8, 8),
(8, 8) and (32, 8). Only the last has a destructor. That field's
table at 0x648dda8 points to the independently registered 21-byte
drop at 0x44e1ab0. The enclosing record has an identical destructor.
The [Option visitor](../RE-002-node115-elf-root-shapes/) at 0x4514b70
checks the first word for zero. Its nonzero path supplies the enclosing
record's exact descriptor 0x648edf0. The corresponding 30-byte drop
makes the same zero check before dispatching to the inner destructor.

The [earlier Hyper comparison](../RE-002-node115-hashbrown-hyper-raw/)
rejected the first 88-byte receiver. The [MapErr](../RE-002-node115-hashbrown-writer-dispatch-raw/)
and [CallInput](../RE-002-node115-hashbrown-callinput-raw/) comparisons
rejected the second one. All three negative findings remain valid for
their original 32-byte projections. [Records](records.json) preserve
these controls, along with the 24 matching FDEs for smaller receivers
that this comparison excludes. The Rust probe uses bytes::Bytes as
a compatible 32-byte first field, with four other fields requiring no
drop. The 88-byte outer record and its Option each emit compiler
descriptors with size 88 and alignment 8.

## Offline proof

The [verifier](rebuild.py) checks complete STT_FUNC sections, compiler
tables and ELF FDEs. It rereads the earlier unplaced visitor model
fields and verifies the live table edges and receiver offsets. It
rejects 408 single-bit changes and four extent mutations. The
[log](offline.log) records two independent compiler roots. No node
or probe executables were run.

Use Python 3.14, pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat in a fresh output directory.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-root-drops-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/root-drops-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build/target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build/target" "$build/probe"
```
