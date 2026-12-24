# RE-002 #11387 · Which unlock body does Condvar call?

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 89df23d4ac8895ac5c4833c5959f2e13c7e24b18.
Only this evidence directory changes.

## Evidence

The [release pair](../parking-release-pair/README.md) measured wait and
lock. The earlier parking-lot-link comparison lists unlock for 0.12.3
and 0.12.5. Here the same wait consumer links the **0.12.2 and 0.12.3**
archive candidates separately. [Raw log](offline.log) binds the call
at ELF VA 0x5bb4c29 through slot 0x64e0f38 to the entire FDE interval
[0x5bb5650,0x5bb59c5). Both probes call the measured unlock symbol via
a RELATIVE slot at wait + 0x5b9. Three direct calls at 0x5bb57da,
0x5bb584b and 0x5bb58f3 reach 0x5c842e0. Their linked counterparts
all reach the same 201-byte Timespec::now symbol.

## Implementation and comparison

Per release 818/885 object bytes agree, then 885/885 after 22 signed
S-4-P placements with observed target layout. No mask. Zero of two raw
bodies, two placement matches. The binary consumer is indistinguishable
from the cdylib for this body and relocation list. Each relocation field
and both body boundaries reject independent one-bit perturbations.

The unique 40-byte overflow diagnostic at 0x94a2c1 and the full 24-byte
record at 0x64c4090 agree. Both linked RELATIVE pointers lead to identical
71-byte rustc paths ending in library/std/src/time.rs, line 429 column 33.
Shifting the target path by one fails. Three other records agree on
coordinates and path suffix but encode 104 versus 73 path bytes. Their
addresses remain conditional. This comparison cannot select a release.
No registration credit beyond existing unlock coverage or gate requested.
Next compare the full clock callee including imported slots and unwind data.

## Reproduce

Use the [archive acquisition and build prerequisites](../parking-release-pair/README.md)
including make fde-index. Upstream MIT or Apache-2.0, unchanged Rust,
same temporary manifest exclusions and cfg warnings. From repository root
with the two pinned archives and offline cache, Rust 1.95.0 ThinLTO,
overflow checks and default parking_lot features, run

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-unlock-clock
for d in work/u87a work/u87b; do
  bash "$q/../parking-release-pair/build.sh" "$d"
  python3 -B "$q/replay.py" "$d" >"$d.out"
  cmp "$q/offline.log" "$d.out"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both fresh builds agreed. Static inspection only. Remaining helpers,
historical feature selection and whole-image identity are open.
