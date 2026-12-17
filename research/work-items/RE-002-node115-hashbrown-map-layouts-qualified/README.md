# RE-002. BTreeMap collection and unwind paths in Wave 3

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Rust probes](rows.rs) specialize BTreeMap::from_iter over Vec rows.
The [compiler bodies](bodies.bin) agree with 46 complete .text FDEs in
16,407 of 18,249 raw bytes and all 16,269 bytes outside 495 unplaced
relocation fields. No complete window is raw equal.

| Group | FDEs | Raw agreement | Agreement outside compiler fields |
| --- | ---: | ---: | ---: |
| [Wave 3](../RE-002-i3929-harness-same-extent-wave3/) prior candidates | 34 | 11,588/13,442 | 11,490/11,990 |
| New compiler output at the same addresses | 34 | 12,088/13,442 | 11,990/11,990 |
| Additional siblings | 12 | 4,319/4,807 | 4,279/4,279 |

The [records](records.json) keep each earlier negative with its original
digest, field mask and comparison. Another twelve already covered FDEs
remain separate. The sibling at 0x3888dc0 uses insert_tail in the small
sort path. All 46 selected bodies use insertion_sort_shift_left.

## Layout evidence and controls

The [earlier bulk_push evidence](../RE-002-node115-sysroot-residual-census/)
and the leaf allocation sizes, row strides and discriminants in the
collection routines guide the layout choices. Some examples follow.

* At 0x239f980 the 56-byte row has a 20-byte key and a bool niche.
  The bulk_push callee is 0x1cddec0. Moving the niche in the distinct
  40-byte layout at 0x38842b0 also changes the resulting function.
* At 0x23aaa10 and 0x387ba10 the 304-byte stride and tag 135 agree
  with the [vote-action types](../RE-001-node115-alt-vote-ordering/)
  and the [map representation](../RE-001-node115-alt-vote-maps/).
  The rebuild compiles the pinned Rust modules offline.
* At 0x388c450 the small sort at 0x4370430 compares 32 bytes at
  0x43704c3–0x43704d1. A four-word key yields the same collection
  code outside fields but a different exception table. Its result is
  retained as a rejected candidate. Aligned and unaligned 32-byte
  keys both reproduce the table and collection code.

The projections do not identify all concrete types. Some different
types emit identical sections. Across 19 functions with nine fields and
27 with twelve, the replay checks the compiler symbol order, direct and
indirect call encodings, native FDE or PLT destinations, shared deallocation
slots where present, and paired drop and cleanup calls. Those destinations
are observations only. No target operand enters a compiler candidate.
Every relocation stays zero. Helper identity, link placement and whole-node
reproduction remain open.

The [rebuild](rebuild.py) retains [all 33 candidates](candidates.bin)
from the pinned harness. It compares them with all complete .text FDEs of
equal length, giving 3,398 comparisons. Five candidates have no matching
FDE outside fields. Each accepted comparison has identical compiler and
native exception-table bytes. For every match the replay toggles the low
bit of each byte separately, then omits each relocation individually to
test the masks. The node and probe are never run.

## Offline proof

The [log](offline.log) records two independent builds with rustc
1.95.0 and pyelftools 0.33. Each uses the pinned tikv-jemallocator
0.6.0 rlib from the [Wave 2 harness](../RE-002-node115-thinlto-wave2-census/w2b/).
The rlib SHA-256 is recorded in records.json. If that harness has
already been built in two separate directories, pass those as the
first argument to rebuild.py and omit the Cargo command.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-map-layouts-qualified
m=research/work-items/RE-002-node115-thinlto-wave2-census/w2b/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    root=$(mktemp -d "$PWD/work/map-layouts-$run.XXXXXXXX")
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$root/target" \
      cargo +1.95.0 build --locked --offline --release \
      --target x86_64-unknown-linux-gnu --manifest-path "$m"
    python3 -B "$d/rebuild.py" "$root/target" "$root/probe"
done
```
