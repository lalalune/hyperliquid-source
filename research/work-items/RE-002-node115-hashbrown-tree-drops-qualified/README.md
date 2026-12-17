# RE-002. BTreeMap destruction and iterator cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [compile-only Rust probe](rows.rs) exercises BTreeMap and its
consuming iterator. The [compiler sections](bodies.bin) reproduce
6,709 of 7,627 raw bytes and all 6,583 bytes outside 261 unplaced
relocation fields. No complete window is raw equal.

| Group | Complete FDEs | Raw agreement | Agreement outside fields |
| --- | ---: | ---: | ---: |
| [Earlier census](../RE-002-i3929-harness-same-extent-census/) and [Wave 2](../RE-002-i3929-harness-same-extent-wave2/) | 43 | 4,643/5,458 | 4,566/4,718 |
| Same addresses with new compiler sections | 43 | 4,795/5,458 | 4,718/4,718 |
| Additional siblings | 20 | 1,914/2,169 | 1,865/1,865 |

The [records](records.json) retain the previous 43 negative comparisons,
original field masks through their pinned census entries, and 222 direct
caller sites with whole-caller digests. Another 75 matching addresses
were already occupied and remain excluded.

## What the comparisons establish

* Forty bodies match compiler specializations of the consuming
  iterator's cleanup guard. At 0x24336c0 the element offset advances by
  176 bytes per index. At 0x2433bf0 it advances by 608. At 0x24356c0
  the shift by six gives a 64-byte stride. At 0x2433ef0 the same
  stride has a further eight-byte displacement.
* Fourteen bodies reproduce IntoIter::drop. For example 0x2484070
  calls 0x2442f30 twice with the same element cleanup displacement as
  the guard at 0x2433ef0. Its unwind path calls that guard.
* Nine bodies reproduce BTreeMap::drop. At 0x247dcd0 the map is
  converted to a consuming iterator before the same traversal and
  guard call. The [replay](rebuild.py) checks repeated dying_next
  destinations and separates element cleanup, allocator loads,
  cleanup-guard calls, unwinding and panic paths.

The Item and Aligned types vary sizes and alignment. Their opaque
destructors retain an out-of-line element call. Other projections
exercise actual String and Vec cleanup. The stand-ins do not recreate
the target element destructors. Some cleanup projections compile to
the same code as a direct drop wrapper. The evidence establishes the
generic loop and field geometry, leaving concrete types and unique
source naming unresolved. The original attribution remains in place.

## Controls

The [candidate archive](candidates.bin) retains 56 complete guard,
map and iterator sections of the observed lengths. The replay makes
27,516 same-length FDE comparisons and records the 364 scores at
selected sites. Six compiler sections have no matching FDE outside
fields. The selected sections agree on exception-table bytes or on
the absence of an exception table. For every selected FDE the replay
flips one bit per byte and omits each relocation individually. All
compiler fields stay zero. Native destinations are observations and
never contribute operand bytes to the probe. The node and probe
are never run.

## Offline proof

The [log](offline.log) records two independent builds with rustc
1.95.0 and pyelftools 0.33. Each uses the pinned tikv-jemallocator
0.6.0 rlib from the [Wave 2 harness](../RE-002-node115-thinlto-wave2-census/w2b/).
The rlib SHA-256 is recorded in records.json. If that harness has
already been built in two separate directories, pass those as the
first argument to rebuild.py and omit the Cargo command.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-tree-drops-qualified
m=research/work-items/RE-002-node115-thinlto-wave2-census/w2b/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    root=$(mktemp -d "$PWD/work/tree-drops-$run.XXXXXXXX")
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$root/target" \
      cargo +1.95.0 build --locked --offline --release \
      --target x86_64-unknown-linux-gnu --manifest-path "$m"
    python3 -B "$d/rebuild.py" "$root/target" "$root/probe"
done
```
