# RE-002. Rust Error slots for Hyper pool and message body failures

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eleven complete `.text` FDEs match [27 compiler bytes](bodies.bin)
with no fields or adjustments. The receipts include eight three-byte
source or cause methods and three one-byte provide methods. The exact
crate version and type identities remain open.

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
hl_w17_conc workspace includes Hyper 0.14.29. [Replay](rebuild.py)
pins all six workspace files and five native compiler objects. Library
codegen unit 04 contains two paired Error and Display tables. The Error
slots refer to cause implementations in units 05 and 13 and Display
implementations in Hyper units 09 and 11.

The native scan requires the same receiver layout, empty drop slot,
Display cross-reference and Debug extent. It compares all seven method
bodies outside compiler relocation fields, and reads each Debug label,
Display text, TypeId and default description. Five tables agree on
every comparison except the 128-bit TypeId. The [records](records.json)
retain all five TypeId discrepancies and 45 rejected comparisons.

| Debug label | Display text | Error tables |
| --- | --- | --- |
| CheckoutIsClosedError | checked out connection was closed | 0x63f92b8, 0x640e7b0, 0x644e870 |
| IncompleteBody | end of file before message length reached | 0x63f9330, 0x649cdc0 |

The three CheckoutIsClosedError tables share one native TypeId.
The two IncompleteBody tables have distinct native TypeIds and could
originate in separate builds. The evidence supports the shared core
methods at offsets 48, 72 and 80. Only full, unmodified compiler
sections enter the result. Shared entries at 0x14c5870 and 0x14c5890
are excluded to avoid duplication. Eight prior Wave 20 A rejections
remain attached to their original addresses. The replay checks 216
individual bit changes and 22 extent changes.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat in a fresh directory. The [offline log](offline.log) covers
two retained compiler builds. No probe or node execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-pool-body-errors-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/pool-body-errors.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/hl_w17_conc/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
