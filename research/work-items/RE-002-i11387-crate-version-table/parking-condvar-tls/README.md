# RE-002 #11387 · Condvar wait and RawMutex handoff

Foundation dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a703e0e94fa5e639d3ea60511c1f90524b6a4de9. Only this
directory changes. Both inputs use the dependency builds from the
[mutex packet](../parking-mutex-tls/README.md) at its documented base.

## Evidence

[Offline log](offline.log) compares the complete ELF VA interval
[0x5bb4670,0x5bb4cfd). The previous parking-lot-link experiment left
60 positions unresolved. The registered harness-rematch-05 candidate
already agrees outside relocations. Here both new objects have 1677
bytes. The binary still differs at 49 of 1531 positions even excluding
the union of both sets of fields and the full 16-byte TLS sequence.
This conservative diagnostic has a different denominator from the
earlier result. The cdylib object matches 1570 bytes raw and all 1677
with the mutex TLS layout and 32 signed S-4-P placements. No final mask.
The 64 bytes of exception data at 0x3fb454 match raw.

An incoming call at 0x5a34b5b uses slot 0x64e73b8. The linked probe
and target both call unlock_slow at +0x5b9 and lock_slow at +0x5ce.
The target slots resolve to 0x5bb5650 and 0x5bb59d0 respectively.
The latter receives edx = 1000000000. The probe slot destinations
are named 885 and 1693 byte functions. Five PC-relative location
placements use observed target addresses and check line/column pairs
and target path suffixes. Source path lengths differ. The compiled
62-byte multiple-mutex diagnostic occurs exactly once at 0x93fcf0.
The location addresses are conditional inputs, not uniquely derived
from those repeated source lines. Separate flips at each byte, an
eight-byte TLS shift and a changed exception byte reject.

## Reproduce

First build both mutex inputs per the linked packet. From repository root

```sh
q=research/work-items/RE-002-i11387-crate-version-table/parking-condvar-tls
bash "$q/build.sh" work/m387c work/c387a
bash "$q/build.sh" work/m387d work/c387b
for n in a b; do
  python3 -B "$q/compare.py" work/c387$n >work/c387$n.out || exit 1
  cmp "$q/offline.log" work/c387$n.out || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both passes agreed. Rust 1.95.0 ThinLTO, overflow checks, parking_lot
0.12.3 default, parking_lot_core 0.9.12 without features. Same MIT or
Apache-2.0 vendor sources, temporary lock and GNU ld partial relaxation
as the mutex comparison. No capture or probe execution. Additional
evidence for node115-harness-rematch-05-5bb4670 only. No new coverage,
historical version selection, helper closure or gate. Next compare the
two public parking_lot releases with this same caller and core build.
