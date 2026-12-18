# RE-002. Vec, IntoIter and in-place cleanup layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Twelve existing rust-alloc FDEs improve from 1,325 to 1,385 direct
bytes out of 1,547. All 1,383 bytes outside the original 41 relocation
fields now agree. Two positions within fields agree incidentally.
There are no new literal matches.

| Compiler family | Native starts | Layout evidence |
| --- | --- | --- |
| Vec::drop | `0x2326070`, `0x2326ae0` | 360- and 352-byte steps, drop starts at +16 |
| Vec::drop | `0x2328440`, `0x2328e50`, `0x2329680` | 696-, 344- and 1,296-byte steps, drop starts at +0 |
| InPlaceDrop | `0x1768f50`, `0x2775b70` | 304- and 88-byte steps |
| InPlaceDstDataSrcBufDrop | `0x2302070` | 88-byte outputs, 168-byte input allocation units |
| IntoIter::drop | `0x28246f0`, `0x2825770`, `0x282a540` | 136-, 120- and 48-byte steps |
| drop_in_place of IntoIter | `0x2ee76e0` | 88-byte steps, external slice cleanup |

[The probe](probe.rs) uses public Rust types and safe calls to retain
function pointers. Iterator collection instantiates the private
in-place guards. Padding and owning fields stand in for unproven
element layouts. The last row changes the probe from the IntoIter
Drop method to compiler drop glue for the same iterator family.
This distinction and each original negative are in
[the comparison records](records.json).

The [compiler bodies](bodies.bin) contain complete STT_FUNC sections.
[Trials](trials.tsv) compare destructor variants in eight profiles.
The selected two-unit profile retains additional pairs of vectors
and iterators. The [replay](rebuild.py) checks the original field
offsets, widths, kinds and addends, the GOT destinations for
`_rjem_sdallocx` and cleanup panic, and the PLT unwind import
where present. It checks every native payload FDE and records a
separate compiler-versus-native length failure for each payload
edge. The eight affected wrappers have payloads of unknown identity.
Neither those children nor the original linked graph receive credit.
The controls flip all 1,547 source positions independently and
redirect every field. No target bytes enter the compiler pool.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-vec-iter-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/vec-iter-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
