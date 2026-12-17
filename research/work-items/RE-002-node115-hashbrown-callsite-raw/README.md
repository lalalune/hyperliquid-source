# RE-002. DefaultCallsite metadata accessors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 38 four-byte .text FDEs that return the first receiver word
match the full unmodified DefaultCallsite::metadata compiler
section, **152/152 bytes**. These are distinct extents. The
dispatch context identifies their role. A four-byte match by
itself would be ambiguous.

## Independent compiler checks

The [probe](rows.rs) retains the trait conversion for the locked
[tracing-core 0.1.34 dependency](../RE-002-node115-tracing-subscriber-link/probe/).
The independent 0.1.36 control uses h2 and tracing-core objects
from [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/).
Both compiler tables have a null drop pointer, receiver size 24,
alignment 8 and these three slots. All complete compiler text
sections are identical across the two versions before placement.

| Offset | Method | Node #115 check |
| ---: | --- | --- |
| 24 | set_interest | All 38 use the same [registered method](../RE-002-node115-tracing-subscriber-link/) at 0x5d002e0, 24/24 raw bytes |
| 32 | metadata | 38 complete methods, four raw bytes each, zero relocations |
| 40 | private_type_id | Each has 10/14 matching raw bytes and a PC32 field addressing 0x453670 |

The [verifier](rebuild.py) uses all 38 RELATIVE references to
set_interest. The descriptors participate in 571 closed cycles.
Each Metadata contains the concrete receiver and table pointers at
+64 and +72, with the receiver pointing back to this Metadata at +0.
The next pointer is initially null, interest at +16 is 255, and
registration at +17 is zero. The receiver sizes, call targets and
method order agree with the compiler tables. An independent text
scan checks adjacent receiver setup and a call to the [registered
DefaultCallsite::register](../RE-002-node115-tracing-dispatch-link/)
at 0x5d000d0. It decodes 1,109 such calls in 379 caller FDEs for 502
receivers and covers all 38 tables. This bound excludes paths with
intervening instructions. The method reads the metadata pointer,
writes next at +8 and changes state at +16 and +17.

The source pointers in those Metadata objects identify 266 sites
under h2, 160 under z_forks/hyper-fork, 118 under hyper, 23 under
alloy-trie, three under jsonrpsee-core and one under base. These are
static site counts. They establish neither crate versions nor
whole-library equivalence.

## Peer attribution and limitations

The [previous census](../RE-001-node115-alt-serde-json-seq-tuples-w2/)
compared the 38 offset-40 peers to String as Any::type_id. That
compiler alias has the same 14 unplaced bytes and the same field as
the tracing-core private_type_id projection. The full dispatch and
Metadata evidence supports private_type_id as the native role. The
[records](records.json) retain the original peer IDs, labels,
projections, offsets, body hashes, scores and unresolved fields.
No peer gains bytes here. The 16-byte TypeId data at 0x453670 differ
from both compiler literals. This comparison leaves that data and
the exact tracing-core version unresolved.

In records.json, links contain receiver, Metadata, source-string
address and path suffix. Register calls contain caller FDE start,
receiver load site, receiver address, load operand and register GOT
slot. The [body archive](bodies.bin) contains only metadata sections.
The replay rejects 1,216 single-bit edits and 76 extent changes.

## Offline proof

The [log](offline.log) records two fresh tracing-core builds and two
independent 0.1.36 control roots. No captured node or probe execution.
Use rustc 1.95.0, Python 3.14, pyelftools 0.33 and capstone 5.0.7 on
Linux x86-64. Repeat in fresh directories. A retained Wave 20 A
target can replace the first Cargo build.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-callsite-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/callsite-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build/target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build/target" "$build/probe"
```
