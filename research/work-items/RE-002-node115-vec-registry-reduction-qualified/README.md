# RE-002. Compiler comparison for the equal-label reduction

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [previous registry probe](../RE-002-node115-vec-registry-reduction-link/)
compiled a 498-byte Vec::dedup_by method using safe Rust with a guard
for ordered row destruction. The [new comparison](records.json) uses
only the [unmodified compiler section](bodies.bin) for 0x231ab80 through 0x231ad72.
Raw agreement is 474/498 bytes. All 474 bytes outside the six compiler
relocation fields agree. All 24 field bytes differ. No placement or
linked bytes contribute to this measurement. The prior 498-byte
linked result is verified separately against its six archived slot
destinations and the original FDE. Switching the active comparison
back to direct compiler bytes removes one raw match and 24 raw-equal
bytes while preserving relocation qualification.

The [rebuild](rebuild.py) verifies the collector call from 0x2cf9fd0
and both .text FDEs. Each object supplies the same sequence of unresolved
GOTPCREL references to bcmp and two releases, repeated twice. Removing
any field or changing one bit outside the six fields defeats qualification.

The [original batch](../RE-007-node115-dex-registry-identity-batch-1/)
491-byte result is checked in full, including its six original fields.
The 504-byte whole-row and 341-byte keep-first cases also remain
unequal in length and receive no aligned score. The array and ordered
pair cases have identical compiler bytes and fields. This does not
identify an original type or establish that the original used scopeguard.

## Offline proof

The [log](offline.log) records two independent sets of release objects.
Use the build procedure from the [previous probe](../RE-002-node115-vec-registry-reduction-link/)
through generation of the two object roots. To verify just this comparison
with existing objects, set `w` to their parent and run the commands below.
Python needs pyelftools 0.33. No node or probe is executed.

```sh
set -eu
d=research/work-items/RE-002-node115-vec-registry-reduction-qualified
(cd "$d" && sha256sum -c MANIFEST.sha256)
for run in one two; do
    python3 -B "$d/rebuild.py" "$w/$run"
done
```
