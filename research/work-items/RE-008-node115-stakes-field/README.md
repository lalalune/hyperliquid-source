# RE-008 #3926 · The epoch stakes JSON field

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 30f55e80c9. Consensus caller, foundation allocation for vendored
serde_json 1.0.154 (MIT OR Apache-2.0). One partial dependency comparison
and zero first-party credit. ELF VAs, exclusive ends.

## Evidence

The [epoch writer](../RE-008-node115-consensus-identity-batch-32/README.md)
at 0x595f490..0x595f649 takes the input address plus 32 at 0x595f527,
loads the six bytes `stakes` at 0x9383ef and calls 0x5110840 at
0x595f53a. Its other field goes to 0x5110d00 at 0x595f556.

At 0x5110840..0x5110a84 the normal path copies the key (length zero uses
pointer 1), releases an old key when owned, and takes the new key
from offset 72 before calling 0x4d52510 at 0x51108fd. A returned tag of
0x8000000000000005 takes the error path and frees the key if nonempty.
The landing pad at 0x5110a64 also releases it. Success calls 0x4ef0f40
with the key and value, then drops a displaced value via 0x50f0750.

The other path checks for a 30-byte key using overlapping vectors at
0x4536b0 and 0x455fd0. They reconstruct `$serde_json::private::RawValue`.
Even an exact match reaches the same error construction. At 0x5110a29
the comparison against the option niche has no dependent branch.
This agrees with serde_json's RawValueEmitter rejecting both None and
Some. The call through 0x64e0b08 gets code 10 and zero line and column.

## Implementation and comparison

[probe.rs](probe.rs) reuses the repository's
[cons model](../RE-008-node115-serde-json-newtype-variant/harness/cons/src/lib.rs)
for Address and L1Map. The field names and order follow the
[option study](../RE-001-i3929-w14n10-stakes-json-option/README.md).
The map element types and original source declarations remain inferred.
A parsing entry point keeps serde_json error handling in the link.
Neither entry point runs. Removing the inline request on the two-field
serializer changes this adapter from 580 to 613 bytes.

[census.py](census.py) follows object relocations from the epoch writer
to identify the first field. Complete STT_FUNC and .text FDE, one
relocation-qualified window, zero raw-equal windows. 525/580 bytes equal
raw and 524/524 outside fourteen four-byte PC32, PLT32 and GOTPCREL
operands. All addends are -4. The verifier checks constants in both
inputs, the direct call destinations, four RELATIVE slots, memcpy
GLOB_DAT and the resume PLT import. S + A - P with the observed
destinations reproduces 580/580 bytes. It compares the CIE excluding
the personality address, FDE range, CFI excluding trailing padding and
24 bytes at the LSDA including padding. Frame pointers and record links
are excluded. No vtable dispatch in this window.

The same build reproduces the following complete bodies outside their
object relocations. They are context only. The two set fields call the
same collector. The map adapter still differs even though its collector
matches. [Offline output](offline.log) records the source and target
hashes, lengths, offsets and controls. The helper comparison does not
qualify all nested relocation destinations.

| Target | Role | Object / target bytes |
| --- | --- | --- |
| 0x4d52510 | Option builder called by this field | 368 / 368 |
| 0x510f740 | Hard validators | 580 / 580 |
| 0x5110d00 | Jailed validators | 618 / 618 |
| 0x50172f0 | Set collector | 683 / 683 |
| 0x4ffdd80 | Pair collector | 763 / 763 |
| 0x50f0750 | Displaced value cleanup | 417 / 417 |

## Reproduce

Linux x86-64, Python 3.12 with pyelftools, Cargo and rustc 1.95.0.
[build.sh](build.sh) uses two existing locked offline dependency builds,
indexmap 2.10.0 and tikv-jemallocator 0.6.0. O3, 16 units, ThinLTO, PIE
and checked overflow. The [record](census.json) indexes the
[unmodified object body](bodies.bin). Two builds agree. All 580
individual low-bit flips, truncation and extension are rejected.

```sh
d=research/work-items/RE-008-node115-stakes-field
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/stakes-field.log
cmp "$d/offline.log" work/stakes-field.log
objdump -d -Mintel --start-address=0x5110840 --stop-address=0x5110a84 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x595f527 --stop-address=0x595f55b artifacts/node/115/hl-node
```

Still different in this build (object versus target bytes) are the
parent 351/441, map field 770/759, insertion 475/1957 and map drop
673/323. No linked image, runtime, or gate claim. Next resolve why
0x51120f0 merges the two iterator constructors before storing the
discriminant while the object stores their fields separately.
