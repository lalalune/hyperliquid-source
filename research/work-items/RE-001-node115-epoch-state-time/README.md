# RE-001 #3929 · EpochState start_time in three Staking readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Reference
`e581b217f38c2cccf0ac86cb45e7db1c10152830` plus the
[Staking default probe](../RE-001-node115-staking-epoch-default/README.md).
Component staking. No gate request.

## Evidence

In the [original proposals](../RE-001-node115-seven-component-closure/members.tsv)
three 622-byte visitors each have one caller, a registered 6,004-byte
EpochState reader. The [prior reader harness](../RE-002-node115-elf-rmp-action-readers/types/src/action.rs)
defaults start_time. The Staking probe required it and missed the reader
extent by 634 bytes. This experiment applies the existing unix_epoch
constructor on omission, retaining the previous epoch duration change.

| Staking | EpochState | Reader raw | visit_seq | Visitor raw | Call at visitor +0x78 |
| --- | --- | ---: | --- | ---: | --- |
| 0x1989970 | 0x1a44d90 | 5,648 | 0x1802e30 | 549 | 0x2726270 |
| 0x31cf310 | 0x3056840 | 5,646 | 0x2f87300 | 546 | 0x3602a60 |
| 0x4963c70 | 0x49f6b90 | 5,652 | 0x47da140 | 548 | 0x5897f10 |

The two Staking calls are at +0x480 and +0x15e3 and the visitor call at
EpochState +0xc01. Each call has a matching object relocation to the
selected callee section. At visitor +0x119 the bytes `be 1a 40 f6 00`
load 0xf6401a into ESI, followed by conditional selection. The same
packed date appears at reader +0xc8a and +0x1001. It encodes 1970-01-01
under the harness's date layout. Four-byte PC32, PLT32 and GOTPCREL
fields are the only masks. The visitor has 4, 10 and 6 respectively.
The Expected descriptor says “struct EpochState with 2 elements”.
The associated vtable has null drop, size 16, alignment 8 and method
0x5c4f180. The two serde_core value.rs Locations give line 1096 column 17.

## Implementation and comparison

[Records](census.json) include hashes, raw difference offsets, operand
destinations, source field triples (offset, type, addend), interpreted
unwind programs and the original extents. Two independent builds give
identical records. All three 9,999-byte parent comparisons still qualify,
with the same object bytes as before. The nested reader and visitor change
from 6,638 and 664 bytes to 6,004 and 622. They match 5,632 and 542 bytes
outside relocations. GNU readelf interpreted CIE and CFA rows agree at
relative PCs for all nine comparisons. The replay rejects shifted call
fields and changes to any of the three date constants and checks that
interior addresses are not FDE starts.

These are comparison-only results. The [low visitor](bodies.bin) was
independently registered by [RE-008](../RE-008-staking-epoch-bytes/README.md)
at 2f523b66e4 as node115-staking-epoch-bytes-1802e30. This packet adds
the third variant and follows the parent and reader chains without
registering any of the three. Their helper destinations differ. In the
[frozen inventory](../RE-001-node115-staking-epoch-default/inventory.tsv)
0x1802e30..0x180309e therefore changes from open to compared just once.
The seven-component total on that basis remains 3,564 with 991 raw,
2,333 relocation only and 240 unregistered. This delta does not include
other lanes' intervening work. The build establishes no production graph,
linked address identity, complete vtable or recursive drop equivalence,
encoded exception-table equality or runtime behavior. Next investigate
the validator tree drop at 0x2473280 (1,065 bytes against 1,049 previously).

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, binutils 2.42,
pyelftools 0.33 and Python 3.12. Use fresh output directories. Reuse the
control build if already present. The harness is copied with its pinned
lock and vendored configuration. No executable is started.

```sh
p=research/work-items/RE-001-node115-epoch-state-time
bash research/work-items/RE-001-node115-staking-epoch-default/build.sh a
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 -B "$p/replay.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay with --write regenerates the comparison records only. The low
visitor in the census is an independent rebuild for cross-checking.
Leave the existing RE-008 registration in place.
