# RE-002. BTreeMap collection over 56-byte and 72-byte rows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [library](rows.rs) specializes BTreeMap::from_iter over a Vec.
The five complete .text FDEs agree in 1,763 of 1,935 raw bytes and
all 1,755 bytes outside the compiler's 45 relocation fields.
No window is raw equal. The original nine unplaced fields per
function remain zero in the [compiler bodies](bodies.bin). The
[records](records.json) keep the native call destinations as
observations only. No target operand enters a candidate.

| Address | Earlier raw | Current raw | Current outside fields |
| --- | ---: | ---: | ---: |
| 0x23a9d10 | 135 | 342 | 341/341 |
| 0x3886850 | 136 | 343 | 341/341 |
| 0x516c960 | unregistered | 343 | 341/341 |
| 0x23b6100 | 189 | 367 | 366/366 |
| 0x3890020 | 190 | 368 | 366/366 |

The [earlier same-extent comparison](../RE-002-i3929-harness-same-extent-wave2/)
matched 134/341 or 188/366 bytes outside fields. The [rebuild](rebuild.py)
checks those four negatives against their original bytes, hashes and
relocations. The previously covered 0x5160cb0 sibling from [L1Map
construction](../RE-001-node115-alt-l1map-bulk/) matches the 402-byte
section and stays excluded.

## Evidence and controls

Earlier [bulk_push specializations](../RE-002-node115-sysroot-residual-census/)
at 0x1cf5d60, 0x3560730, 0x1d23640 and 0x3577680 suggested
20-byte keys with a 36-byte value and u64 keys with a 64-byte value.
Two value layouts per width give identical sections. The layout
projections leave the original concrete node types unresolved.

The [driver](main.rs) retains the collection specializations in a
library with the keep_library setting. Omitting that setting lets
the compiler emit them in the binary. The driftsort_main call
changes from an indirect GOTPCREL reference to a direct PLT32 call,
and the two sections shrink to 376 and 401 bytes. The [candidate
archive](candidates.bin) includes both projections of all four
lengths. Different extents receive no aligned score.

All six matching FDEs including the excluded sibling have identical
exception tables to their respective compiler sections. At each
address the replay checks every single-byte low-bit change, deletes
each relocation separately and decodes the original direct and
indirect references. No linked-body, helper or whole-node identity
is inferred from these checks. The node and probe are never run.

## Offline proof

The [log](offline.log) records two independent builds with rustc
1.95.0 and pyelftools 0.33. Each uses the pinned tikv-jemallocator
0.6.0 rlib from the [Wave 2 harness](../RE-002-node115-thinlto-wave2-census/w2b/).
The rlib SHA-256 is recorded in records.json. If that harness has
already been built in two separate directories, pass those as the
first argument to rebuild.py and omit the Cargo command.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-map-rows-qualified
m=research/work-items/RE-002-node115-thinlto-wave2-census/w2b/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    root=$(mktemp -d "$PWD/work/map-rows-$run.XXXXXXXX")
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$root/target" \
      cargo +1.95.0 build --locked --offline --release \
      --target x86_64-unknown-linux-gnu --manifest-path "$m"
    python3 -B "$d/rebuild.py" "$root/target" "$root/probe"
done
```
