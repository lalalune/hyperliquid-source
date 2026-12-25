# RE-009 #3910 · Directory set destruction and iterator destinations

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8b762307a1b220282e7b60fea8e3c6e28ad97497. Static ELF VAs.
Follow the [vector releases](../vector-unwind/README.md) to the owning
set at rsp+0xa8. Does its cleanup reach the same destructive iterator
as the scanner, including the same panic destinations?

## Evidence

| Scanner | Set call | Set drop | dying_next | navigate.rs 600:48 | 198:39 |
|---|---|---|---|---|---|
| 0x25d3f20 | 0x25d4c7b | 0x2472d50 | 0x24495b0 | 0x642fba8 | 0x642fc20 |
| 0x59ffa30 | 0x5a0078b | 0x524ebc0 | 0x51ded00 | 0x64a36e8 | 0x64a37a8 |
| 0x4468e30 | 0x4469990 | 0x392f780 | 0x3909c40 | 0x646ebc0 | 0x646ec38 |

Each landing pad calls a distinct 196-byte destructor. An absent root
zeroes the iterator tag and count. The initial call at +0x61 and loop
call at +0x86 both reach the 938-byte function also called directly
at four scanner sites. A null returned node exits. Otherwise the loop
uses a 24-byte stride and skips sized release for zero string capacity.
This supports the directory BTreeSet<String> interpretation in the
[caller map](../README.md). Shared layout leaves original type names open.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, GNU binutils,
Rust 1.95.0 and cached crates for the home-error-cleanup lockfile

```sh
bash research/work-items/RE-009-node115-checkpoint-scan-calls/set-unwind/build.sh
```

## Implementation and comparison

Change types: non-ui
Test results: Two independent ThinLTO links agree on both bodies and
relocations. The default allocator produces 192 and 823 bytes. The
vector packet supplies shared static reading and comparison routines.
Proof of change: All three fresh set drops agree on 186/196 bytes each
before placement and 196/196 after resolving two PLT32 references and
one GOTPCREL to 0x64df4a0. Their FDE instruction bytes agree after
the augmentation. All 21 E8 destinations above resolve as expected.
Runtime logs: [Offline comparison](offline.log) records complete FDE
bounds, raw code, CFI, LSDA, hashes, calls and placements. make verify
passed on the base. make catalogue-check again reported stale
research/catalogue/byte-coverage.json on that base.

### Separate iterator results

* Fresh probe raw equality is 139, 139 and 140 of 938 bytes. Each
  has 769 differing bytes outside its linker fields. Branch ordering
  differs from +0x17. CFI differs too. Each 20-byte LSDA matches,
  including the landing offset 0x3a8. This build fails code identity.
* The existing [Wave 20](../../RE-002-node115-wave20-sysroot-mono-census/README.md)
  cg2 compiler body at offset 71140 has 906/938 raw equal per copy.
  Replay uses its eight recorded four-byte relocations with addend -4.
  The four sized releases resolve through 0x64df4a0 to 0x635de30.
  Two failure calls use 0x64df830 to 0x1680c10. The two PC32 references
  select the distinct Locations above. All six RELATIVE pointers resolve
  to 0x43a956. Full compiler path, length, line and column match the
  fresh source records. Exchanging the two records fails equality.
  Placement gives 2814/2814 bytes without masking. This reuses archived
  compiler output, with no new Wave 20 build or claim about its CFI.
* Single-bit discrepancies at all 3402 individual byte positions break
  the two successful comparisons, including their relocation fields.

## Limits

Existing dependency windows only. No duplicate registrations or gate
change requested. Full reader identity, allocator and panic internals,
and enclosing scan unwind coverage remain open. Next isolate the codegen
context that reproduces the iterator branch order with String keys.
