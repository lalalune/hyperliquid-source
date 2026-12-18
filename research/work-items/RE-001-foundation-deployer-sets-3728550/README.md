# RE-001 #3906 · DeployerState and Hip3Schema JSON map visitors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison of two foundation map visitors. No target execution.

## ELF observations

| Parent descriptor | Parent call | Dispatcher and call | Map FDE interval | FDE record |
|---|---|---|---|---|
| DeployerState, five elements, slot 0x647d640 | 0x4103600 | 0x3c81ab0 at 0x3c81ce2 | [0x3728550,0x3728916) | 0x1202838 |
| Hip3Schema, seven elements, slot 0x647b388 | 0x3ffc3db | 0x3c9abb0 at 0x3c9ade2 | [0x372dcf0,0x372e0b6) | 0x1203110 |

The parent functions at 0x4102fb0 and 0x3ffbbf0 load the descriptors at
0x4103c8c and 0x3ffc75c. Both map entries save DL at +0x1e. Each tests
for a key via 0x3f479f0, reads values via 0x3fcd5d0 and references the
13 bytes of duplicate key at 0x79dce8. Three of 22 references separate
the two full STT_FUNCs. Offsets below start at the displacement.

| Offset | Model | DeployerState | Hip3Schema |
|---|---|---|---|
| +0xbd | enum key | 0x3d39490 | 0x44ff5f0 |
| +0x183 | row growth GOT slot | 0x64e6910 | 0x64e6700 |
| +0x2de | from_unique_rows | 0x3cc08e0 | 0x3cb9cd0 |

RE-010-node115-sub-deployer-table-decode lists 0x372dcf0 among
the callers of 0x3cb9cd0. The parent chain above extends that result
to Hip3Schema. The same parent loads sub_deployers at 0x3ffd53b
from 0x7c1b36.

Both growth slots resolve to 0x43bbe20. The vector cleanup at +0x370
even shares the Hip3 drop symbol in the compiled object. Substituting
each of the three differing fields in each direction passes the masked
comparison and fails the destination check. Truncating, extending,
shifting the start by one or flipping the low bit at any byte fails.

## Reconstruction and limits

The model pairs OutcomeSubDeployerActionVariant or Hip3DeployActionVariant
with BTreeSet<User>. It adapts the repository's MIT epoch/vault JSON
visitor and checker, RE-008-alt-oracle-hip3-template types and
RE-001-i3920-hip3-check-and-subdeployers action layout. The Serde model
retains two JSON entry paths, library append and collection, and consuming
set iteration in both directions. Keeping a MessagePack consumer and
16 units gave a 694-byte visitor with out-of-line slice cleanup. The
four-unit JSON build inlines the 32-byte row walk. It calls dying_next
at 0x39094e0 and uses 0x3935f50 on unwind. These helper bodies (938 and
139 bytes), vector drop at 0x36d29c0 and both enum readers (715 and
1084 bytes) also qualify by relocation mask. No helper credit.

Distinct symbols in separate sections have identical unlinked text
and different bindings. Each covers one 966-byte target interval once.
Neither is raw equal. Together 1776/1932 raw bytes match, 1756/1756
outside 44 disjoint four-byte ELF PC32, PLT32 or GOTPCREL fields with
addend -4. census.json and bodies.bin retain differences, fields,
symbols, destinations, source bytes and hashes. offline.log records
both builds. The JSON time replay compares CFI excluding personality,
CIE delta, initial PC and LSDA pointer, checking personality slot and
80 LSDA bytes per function separately.

Exact source types and wire names remain inferred. The value reader
is 1061 vs 1351 bytes, peek_error 61 vs 102 and the two collectors
835 vs 706 and 618 vs 487. Panic Location references read.rs line
597 column 9 vs target line 570 column 9. Next isolate the set reader
at 0x3fcd5d0. Nested calls, data, vtables, complete unwind, linker
identity and the component gate remain open.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Use empty output directories. The stream build uses locked offline
dependencies. Pass --reuse to build.sh for existing independent stream
builds. The final crate uses opt-level 3, overflow checks, v0 mangling,
ThinLTO and four units. Only compiler objects are compared. Library
metadata differed between directories while all six rows archive
object members and the emitted binary-crate objects agreed.

```sh
p=research/work-items/RE-001-foundation-deployer-sets-3728550
bash "$p/build.sh" work/set20a
bash "$p/build.sh" work/set20b
python3 -B "$p/check.py" work/set20a work/set20b >work/set20.log
cmp "$p/offline.log" work/set20.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Generation uses --write on check.py and --register in place of --verify.
