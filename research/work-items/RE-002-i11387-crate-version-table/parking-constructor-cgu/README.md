# RE-002 #11387 · Does Cargo partitioning explain the constructor mismatch?

Foundation, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 50a07c848f3b4a1272368381ae9bf32ff0fd70c0. Only this packet changes.

## Evidence

[Previous comparison](../parking-thread-table/README.md) found 589 bytes
and a different exception table in both jemalloc probes with 16 Cargo
codegen units. Setting the Cargo release count to one while retaining
16 on the final rustc invocation reproduces the entire 590-byte FDE
at ELF VA [0x5bb6460,0x5bb66ae) for **both** parking_lot_core 0.9.10
and 0.9.12 with parking_lot 0.12.3. The [log](offline.log) includes
target calls at 0x5bb640b and 0x5bb6223 and the probe create_hashtable
edge. An earlier attempt to reuse the allocator replay failed because
its fixed Condvar call offsets moved. No Condvar match assumed here.

## Implementation and comparison

For each release 539/590 unlinked object bytes agree. All 590 agree
after signed S-4-P placement of 12 GOT, two direct and three data
fields against target layout, without masks. Each indirect destination
is checked against the probe symbol and the target RELATIVE entry.
Location placement uses line and column only. The growth call now
starts at +0x12c and the pointer reload follows at +0x132. The full
40-byte LSDA at 0x3fb4e4 agrees including the +0x215 landing pad.
Flips at both endpoints, every field and LSDA +4 reject. System
allocation still produces 645 bytes twice. Four candidates per build,
zero raw matches, two placed matches and two extent mismatches.

## Reproduce

From repository root use the [allocator prerequisites](../parking-table-allocator/README.md)
including make fde-index, two checked upstream archives and cached
allocator. Same temporary manifest exclusions, features and MIT or
Apache-2.0 and bundled jemalloc terms. The two fresh consumer builds
share the allocator. Static only. Ignore symbol suffixes in log text only.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-constructor-cgu
w=work/i11387dec
mkdir -p "$w"
sed 's/CARGO_PROFILE_RELEASE_LTO=thin/CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_LTO=thin/' "$q/../parking-table-allocator/build.sh" >"$w/build"
for n in a b; do
  bash "$w/build" "$w/$n" work/jc11387
  python3 -B "$q/compare.py" "$w/$n" >"$w/out$n"
done
for f in "$w/outa" "$w/outb" "$q/offline.log"; do
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g;s/Lanon\.[a-f0-9]{32}/Lanon.HASH/g' "$f" >"$w/check.log"
  if [ "$f" = "$w/outa" ]; then cp "$w/check.log" "$w/ref"; fi
  cmp "$w/check.log" "$w/ref"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Both runs agree. Retain node115-thinlto-5bb6460. This expands the
known compatible builds without identifying historical flags or
release. No new registry bytes or gate. Next check the three panic
locations and overflow callees. Native bodies and full ELF remain open.
