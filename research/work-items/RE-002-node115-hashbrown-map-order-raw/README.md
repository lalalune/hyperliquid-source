# RE-002. Wide key and endpoint insertion sort

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [safe Rust probe](map.rs) reproduces four complete .text FDEs
of core::slice::sort::shared::smallsort::insertion_sort_shift_left.
The [unmodified compiler bodies](bodies.bin) agree in all 1,965
bytes. Each winning STT_FUNC spans one executable section with
no relocations. No mask or link adjustment is used.

| Row shape | FDE starts | Raw bytes each |
| --- | --- | ---: |
| Four-word key and four-word value | 0x26cbc00, 0x43733a0, 0x53e9410 | 323 |
| (IpAddr, u16) key and u64 value | 0x26ceb80 | 996 |

The [rebuild](rebuild.py) checks each candidate against every
equal-size .text FDE, verifies six BTreeMap caller digests and
decodes nine calls from outside the matched functions. The [earlier
layout evidence](../RE-008-node115-l1map-entry-global-layouts/)
at 0x23ad430 supports the endpoint projection.

The wide sort compares 64-byte rows at offsets 0, 8, 16 and 24.
It subtracts the low word then propagates borrow through the next
three words. Both comparison sites fold the four differences with
OR to test equality. This agrees with ascending unsigned order on
a little-endian four-word key. The [twin labels](../RE-001-node115-foundation-fde-twins/)
at 0x23a5800 and 0x516a430 refer to a layout-equivalent ([u8; 20],
u64) key. The helper establishes arithmetic on all four words.
Neither those labels nor this comparison identify the original Rust
types. No caller credit or ownership changes are included.

## Compiler controls

The [archive](candidates.bin) retains all 15 emitted insertion
sections. The [records](records.json) give the symbols, controls,
compiler settings, hashes and callers. Four codegen units reproduce
all three wide sorts at both default and raised inlining thresholds.
One unit produces 321 bytes. Array ordering and the portable
subtract-with-borrow projection both fail the full comparison.

For the endpoint projection, a four-unit default build emits a
77-byte wrapper with a call to insert_tail. Raising the LLVM inline
threshold to 900 yields the 996-byte match. With one unit the
raised threshold yields 1,006 bytes and the default emits no separate
insertion function. The experiment does not establish the original
compiler flags. All 15,720 single-bit changes and eight extent
changes fail.

## Offline proof

The [log](offline.log) records two independent builds with rustc
1.95.0, LLVM 22.1.2, pyelftools 0.33 and Capstone 5.0.7 on Linux
x86-64. No captured node or compiled probe is executed.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-map-order-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    build=$(mktemp -d "$PWD/work/map-order-$run.XXXXXXXX")
    python3 -B "$d/rebuild.py" "$build"
done
```
