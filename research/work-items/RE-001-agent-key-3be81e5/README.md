# RE-001 #3914 · Which key reaches the hash at 0x3be8210?

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5490024a7f with the lane's [cleanup packet](../RE-001-agent-cleanup-39052e0/)
(tree 25da618a97cb0b7e922697bf6f4bb8f67609e45e). This comparison follows
the hash, lookup and vacant key from the cursor output, then checks why
the normal null-root exits can skip stores. Partial, no window or gate.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and GNU binutils 2.42.

```sh
D=research/work-items/RE-001-agent-key-3be81e5
tmp=$(bash "$D/build.sh")
python3 -B "$D/check.py" "$tmp" >"$tmp/replay.log"
cmp "$D/offline.log" "$tmp/replay.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3be7fc0 --stop-address=0x3be8654 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x39094e0 --stop-address=0x390988a artifacts/node/115/hl-node
```

The two clean directories use the [allocator build](../RE-001-agent-tree-inserts/rehash.sh)
and its allocator.lock. Keep the control ELFs, add the two range callers
from the cleanup experiment and relink with [schedule.rs](schedule.rs).
This moves the pair by value and consumes each remaining tree through an
inline library function. Both builds use release opt-level 3, overflow
checks, ThinLTO, 2 library and 16 binary codegen units and --emit-relocs.
These are independent Rust hypotheses. The original crate boundaries
and flags are unknown. Only static readers inspect the ELFs.
Use --write on check.py to regenerate records.json and body.bin.

## Evidence

All coordinates are ELF VAs. The call at 0x2be4149 resolves through
0x64e7908 to FDE [0x3be7fc0,0x3be8654). The compiled FDE is
[0x3beb0,0x3c544). Both allocate 0x178 stack bytes. The rdx spill at
+0x1a and the address passed to the fourth retain at +0x4aa now both
use rsp+0xf8. The control spill was at rsp+0x118.

| Call | Target offset | Rebuilt offset | Target destination |
|---|---:|---:|---:|
| Pair cursor | 0x1e2 | 0x1e2 | 0x39052e0 |
| Hash | 0x250 | 0x251 | 0x4717440 |
| Find | 0x2a2 | 0x2a0 | 0x3ee64f0 |
| Vacant insert | 0x32f | 0x334 | 0x3ec7f10 |
| Nonce sweep | 0x4b5 | 0x4b5 | 0x3ed33f0 |
| Single cursor | 0x536 and 0x5b6 | 0x536 and 0x5b6 | 0x39094e0 |

After the nonzero output test, let P be the returned node pointer plus
8 plus 40 times the index from rsp+0x60. Both bodies copy P[0..40)
to rsp+0x100 in chunks of 16, 16 and 8. At 0x3be81e5 the target sets
rdx to P+20. It also copies the last four and first sixteen bytes of
P[20..40) to rsp+0x140 and rsp+0x130. The hash receives P+20 directly.
The rebuild keeps rbp at rsp+0x114 and passes rsp+0x130 to the hash.
After the call the target reads the rsp+0x130 copy, while the rebuild
reads from rbp. Both put that 20-byte key at rsp+0x80. The find
argument at rsp+0xa0 points to this key and includes the two words
from tracker+0x128. A miss copies the same key to rsp+0x68 for r8
before zeroing the two words of the initial tree at +0x80 and +0x90.
Each index check branches on unsigned greater-or-equal to +0x5d5.
Both successes multiply by 56 and join at +0x35d versus +0x362.

These observations support using the second address as the user key.
The inference assumes valid nonaliasing tree and stack storage and
ordinary System V callee saves. No equality of pointer identities or
arbitrary memory effects is implied.

## Null-root boundary

At 0x3be847a and 0x3be8503 the target tests the roots at rsp+0xe0 and
rsp+0xc0. With a root, both links construct the nine words at rsp+8 as
`[1,0,root,height,1,0,root,height,count]`. Without a root, the target
writes only the two zero tags and zero count. The rebuild uses setne
and stores all nine words, including a load of the unused height slot.
A present root with zero count takes the present-root path.

The [checker](check.py) follows the no-root case into 0x39094e0
and 0x3ab30. Count zero selects +0xa9 and +0x149 respectively. Both
load the first four words, clear the first tag and branch on the old
tag unequal to one. At +0x12e and +0x35c they store zero in the output
and return. The three extra loads do occur but their values are never
dereferenced on that path. Both caller loops repeat only for nonzero
output. This explains the skipped stores for that branch alone.

## Comparison and limits

[Raw results](offline.log) and [records](records.json) preserve both
frames, exception routes, all parent differences, relocations and
helper bodies. [body.bin](body.bin) is the entire rebuilt caller.
Unmasked agreement rises from 677 to 868 of 1,684 positions. All 31
external references resolve and the 15 exception routes pass the
cleanup comparison. Thirteen reference offsets differ. The raw LSDA
differs and the probe has four trailing CFA padding bytes.

The maintenance comparator checks four retains, their four loops and
ten helpers including the hash and find. Across those 18 distinct FDEs
8,521 of 9,097 bytes agree raw and all 8,513 outside 146 checked
four-byte displacement fields agree. No additional credit. The 66 parent
controls alter references and extent boundaries. A further 13 parent
and four cursor mutations per side change the key split, bounds, floor,
drain or empty return paths. The helper pass rejects 3,369 mutations.

Neither 938-byte cursor matches in this link. The six-unit results are
separate. The insert is bound to its symbol here. An exploratory
extension through rehash.analyse with allocator=True stopped at the
0x34bd400 unwind comparison. No recursive insert, allocator, vtable or
whole-ELF equivalence is claimed. Next isolate the CFI difference at
0x34bd400 and the hash argument promotion at 0x3be81e5.

## Follow-up · Resolving 0x34bd400 in this link

Run on the same two directories as above.

```sh
python3 -B "$D/insertions.py" "$tmp" >"$tmp/trees.log"
cmp "$D/trees.log" "$tmp/trees.log"
```

The initial comparison stopped because neither prior link's padding
pattern fits this build. The original 16-unit link has four additional
trailing DW_CFA_nop bytes in the predicate and fold. The six-unit link
has them in the predicate and split. The schedule link has them in all
three, 0x3da7d60, 0x3d3a760 and 0x34bd400. The tree verifier now checks
this exact combination for the schedule .text SHA-256 in [trees.log](trees.log).
The parent has its own verified 1,684-byte extent and the displacement
of insert_unique is at +0x335. The earlier profiles retain their
distinct extent, field and CFI requirements. [trees.json](trees.json)
keeps the target and linked frames, field destinations and offsets in
[trees.bin](trees.bin). This comparison requires the additional four
zero bytes and does not trim arbitrary zero suffixes.

The occupied and new row paths in this same link now include the
1,030-byte insert_unique at 0x3ec7f10 → 0x37a00 (956 raw, 954 of
954 outside 19 fields). Both drop calls still reach the same
849-byte function. Its full identity in this configuration remains
open. The 2,458-byte split at 0x34bd400 → 0x351f0 agrees at all
2,298 positions outside 40 checked fields. Both 0x43bd550 copies
at 0x32be0 and 0x3c580 are verified. Count that target once. The
22 distinct insertion and reserve targets overlap the original 18
at 0x3900d60 only, with the same linked address 0x3a9a0. The union
of 39 helpers and loops gives 23,411 of 25,147 raw positions and
23,375 of 23,375 outside 443 four-byte fields. The insert verifier
changes each source byte, each target displacement and the extents
on both sides. See the per-body rejection counts in trees.log.

This is one compiled configuration. It excludes the unmatched parent
and cursor bodies, and does not add coverage from the other builds.
The next question is whether the hash can consume P+20 directly
while preserving the three split bodies and both single-tree drains.
