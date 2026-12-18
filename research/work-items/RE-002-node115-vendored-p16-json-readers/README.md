# RE-002 #3929 · Rebuild 20 more derived JSON struct readers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[The first packet](../RE-002-node115-elf-json-struct-readers/README.md) left 394 struct
readers open because its field types did not give the same code. Which types do the readers
on part 16 of the vendored-crates list need?

## Evidence

Change types: non-ui

Proof of change: [The structs](src/structs.rs) are independent Rust on the vendored serde
1.0.229, serde_json 1.0.154, indexmap 2.7.1 and hashbrown 0.15.2. [Replay](replay.py) matches
20 complete FDEs, 94,620 bytes, of which 87,500 are equal before placement. All 87,208
bytes outside relocation fields agree. Operands are read from #115 and checked; nothing is linked.

| Address | Struct | Bytes |
| --- | --- | ---: |
| `0x3fd6200` | `Level` | 6,455 |
| `0x3fda730` | `OpenOrderTracker` | 3,103 |
| `0x4009ad0` | `Proposal` | 7,955 |
| `0x4018390` | `UserStateSerde` | 7,422 |
| `0x401ad80` | `PositionMap` | 3,584 |
| `0x401bb80` | `SealedHeaderWire` | 3,055 |
| `0x4029300` | `ValidatorL1StreamTracker` | 2,851 |
| `0x4035850` | `ValueState` | 4,216 |
| `0x4038740` | `Mempool` | 4,046 |
| `0x403fd60` | `UserStateSerde` | 7,422 |
| `0x4065df0` | `TransactionSignedWire` | 3,539 |
| `0x406a210` | `EvmEscrowLimits` | 1,761 |
| `0x4070c00` | `SealedBlockWire` | 4,082 |
| `0x40c1080` | `Level` | 6,455 |
| `0x40c5220` | `LocusMisc` | 5,992 |
| `0x40c7460` | `BuildBlockContext` | 4,886 |
| `0x40c8780` | `StakingLinkTracker` | 2,894 |
| `0x40cc700` | `ValueState` | 4,167 |
| `0x40e67b0` | `OutcomeSpec` | 6,552 |
| `0x4105ad0` | `ValueState` | 4,183 |

What the code needed beyond the first packet:

* Map fields are the 64-entry pair map of [the small-map packet](../RE-002-node115-elf-json-small-map/README.md).
  The size of a pair follows from the freed size, for example 41 bytes in `StakingLinkTracker`.
* Which part of the B-tree drop glue is a function of its own depends on its other users.
  [Further users](src/keep.rs) reproduce the division of #115 for each pair type.
* `ValueState` is generic. Its instances share one reader of field names, which is therefore called
  and not inlined. The two maps may have different key types.
* `OpenOrderTracker` holds an IndexMap with a 112-byte bucket. Its table is freed with the
  alignment flag of jemalloc, so the allocator here computes that flag.
* Newtypes matter. `OutcomeSpec` only matches if `s` is a derived newtype around an array of two structs
  that are read in full, and `SealedHeaderWire` only if `hash` is a derived newtype.
* Vectors have to be real vectors. The body of `SealedBlockWire` is dropped by compiler glue for three of them,
  with rows of 304, 768 and 48 bytes. The block in `BuildBlockContext` has 336-byte transactions instead.
* `Level` and `UserStateSerde` are generic with two instances each, `EvmEscrowLimits` rejects unknown fields.

Checks are those of the first packet: the struct name that the visitor writes, key constants,
switch tables, vtables and panic locations. In addition, every field that a stand-in reads has
to call the #115 address in the name of the stand-in. Each called name has one target,
except the reader of `u64`: #115 has two copies, `0x3ef2dc0` and `0x3ef3110`, with the same instructions and
other data operands.

Assumptions: `Read<T, READER>` fields are stand-ins. `T` has the size, niche and drop glue that the
code shows, not the recovered type, and the element types of the maps are layouts only.
`AT` parameters state the address of a generic instance and have no counterpart in #115.
The structs of the first packet are compiled along so that shared helpers stay out of line.
They are not counted here.

Open: [structs.rs](src/structs.rs) also holds models that do not match and get no credit.
`UniqueKeyState` (three copies of 3,286 bytes) differs by 4 bytes of length in the placement of the block that
reports a missing `vts`. `HashHardQuorum` (two copies of 5,163 bytes) inlines its reader of field names here but
not in #115. `UserData` (3,300 bytes) sets up its thread-local hasher keys differently.
`SettledOutcomeHistory` (10,706), `SettleOutcomeArgs` (6,717), `ExchangeCounters` (5,745) and
`L1ToEvmNativeTokenTransfer` (2,487) call the same readers but place locals differently. LSDAs are not
compared. No captured code was run. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes of every function, shift every
operand, change strings, tables and locations, and exchange the reader of a field.

Runtime logs: [Compilation and replay](offline.log) of two separate builds on Linux x86-64 with
rustc 1.95.0, Python 3.12.3 and pyelftools 0.33.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-vendored-p16-json-readers
for d in work/p16-a work/p16-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/replay.py" work/p16-a work/p16-b
python3 -B -m unittest -v tests/test_vendored_p16_json_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
