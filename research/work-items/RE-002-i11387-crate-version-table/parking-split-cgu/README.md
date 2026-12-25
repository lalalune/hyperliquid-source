# RE-002 #11387 · Condvar and table construction in one link

Foundation dependency on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base acfbcad1c2be4fd8e89034cbe6b57f96a8541a33. Only this packet changes.

## Evidence

The [constructor experiment](../parking-constructor-cgu/README.md)
reproduces HashTable::new but breaks the wait caller comparison.
The [log](offline.log) resolves the linked slots for each core release.
With one release codegen unit, wait has one create_hashtable relocation
at instruction +0xe9. Mutex lock and unlock calls occur at +0x4bc and
+0x4e5 respectively. Wait and lock measure 1442 and 1514 bytes.
No truncation or alignment credit for these controls.

Keeping one unit specifically for parking_lot_core and restoring the
16-unit release profile elsewhere produces 14 parking_lot objects and
one core object. The caller at ELF VA 0x5a34b5b reaches wait. Both
create calls (+0xfa, +0x3ef), unlock (+0x5b9), lock (+0x5ce) and
ThreadData::new (+0x5fa) agree with the target. Create calls the
measured constructor at +11 in the same jemalloc link.

## Implementation and comparison

| ELF VA | Object equal | Placed equal | LSDA bytes |
|---|---:|---:|---:|
| 0x5bb4670 | 1570 | 1677/1677 | 64 |
| 0x5bb59d0 | 1598 | 1693/1693 | 52 |
| 0x5bb6400 | 85 | 95/95 | unmeasured |
| 0x5bb6460 | 539 | 590/590 | 40 |

Per release, zero raw matches and four complete FDE placement matches.
No masks. GNU ld partial TLS relaxation and signed S-4-P fields use
observed layout including panic addresses. Source path lengths differ.
Eight-byte TLS shifts and individual wait and lock byte flips reject.
System allocation gives 77 and 645 bytes for the last two functions.

## Reproduce

From repository root first reproduce the constructor packet including
both baseline builds, FDE index and cached allocator. Same public
MIT or Apache-2.0 dependencies and bundled jemalloc terms, temporary
manifest exclusions, ThinLTO, overflow checks and rustc 1.95.0.
Static only. Two fresh consumer trees share the allocator.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-split-cgu
w=work/i11387split
mkdir -p "$w"
sed '/^  cargo generate/i\  printf "\\n[profile.release.package.parking_lot_core]\\ncodegen-units = 1\\n" >>"$m"' "$q/../parking-table-allocator/build.sh" >"$w/build"
for n in a b; do
  bash "$w/build" "$w/$n" work/jc11387
  bash "$q/replay.sh" work/i11387dec/$n "$w/$n" >"$w/out$n"
done
for f in "$w/outa" "$w/outb" "$q/offline.log"; do
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g;s/Lanon\.[a-f0-9]{32}/Lanon.HASH/g' "$f" >"$w/check"
  if [ "$f" = "$w/outa" ]; then cp "$w/check" "$w/ref"; fi
  cmp "$w/ref" "$w/check"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Both runs agree apart from symbol suffixes. This establishes joint
compatibility for parking_lot 0.12.3 with core 0.9.10 and 0.9.12.
Neither historical flags nor version are uniquely determined. Keep
existing harness-rematch-05, timed-acquire and thinlto registrations.
No new coverage or gate. Next follow the TLS initializer at 0x5bb5130.
