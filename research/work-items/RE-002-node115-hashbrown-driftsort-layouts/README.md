# RE-002. Stable sort temporary storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Three existing Rust core driftsort_main FDEs improve from 640 to 686
literal positions among 779. All 683 bytes outside the original 24
relocations now agree. Three bytes inside fields agree incidentally.
Both [compiler bodies](bodies.bin) are entire executable sections.
The two 258-byte windows share one compiler range.

| Native entry | Element bytes | Buffer cap | Temporary Vec drop | Inner sort |
| --- | ---: | ---: | --- | --- |
| `0x36e2350` | 352 | 22,727 | `0x36ce9d0` | `0x3de7110` |
| `0x36fc1d0` | 352 | 22,727 | `0x36ce9d0` | `0x3e61d00` |
| `0x36ef0f0` | 384 | 20,833 | `0x36d3080` | `0x3dfa9e0` |

The cap applies to one branch of the buffer sizing calculation.
The constants equal integer division of 8,000,000 by the respective
element size. The allocation sizes use alignment 16 and the temporary
drop visits elements at +16 and +0 respectively.

## Compiler controls and remaining differences

The [string](strings/probe.rs), [byte container](bytes/probe.rs)
and [record](records/probe.rs) probes use public stable slice sorting.
Changing payload drop behavior and interior mutability changes both
the cleanup path and the short-run threshold. The [matrix](trials.tsv)
retains all 24 profiles. The chosen record build uses a BTreeMap
payload and an atomic key field. Those are layout stand-ins. The
original payload and comparison function remain unknown.

The [report](records.json) includes the prior mismatches, all GOT and
unwind observations, temporary cleanup and unresolved children.
Referenced temporary destructors of 194 and 195 bytes reproduce both
compiler hashes in [the existing Vec drop evidence](../RE-001-node115-foundation-vec-drop-variants/).
Their common element destructor at `0x3d85960` is 748 bytes against
243 in this build. The inner sort lengths are 2,259, 1,971 and 3,615
bytes against 1,794, 1,794 and 1,858 in the table's row order. These
are separate failures. No helper receives additional credit.

All source operands at relocation positions are zero. The verifier
checks all original offsets, kinds, widths and addends, each individual
compiler-byte mutation and a redirection per relocation. No node
operands are transplanted. No literal window or completion gate follows.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-driftsort-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/driftsort-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
