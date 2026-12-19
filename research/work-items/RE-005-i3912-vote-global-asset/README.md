# RE-005 #3912 · The second element of VoteGlobalAction B

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire, vendored-crates dependency. Source reference f76d25817e.
Which wrapper does the pretty JSON tuple writer place inside Some?

## Observations

All coordinates are ELF virtual addresses. The dispatcher at 0x36aef70
calls 0x46bd4e0 at 0x36b0549 with the names Action, VoteGlobal, type
and VoteGlobalAction. The payload subtracts 0x14
from the first word and selects 0x4d on borrow. The signed offsets at
0x7d7410, 0x7d7414 and 0x7d7418 are relative to 0x7d73ac and lead to
A, B and C. Thus input word 0x2e selects slot 26, an internal layout
observation. At 0x46be887 the B block calls the tuple
constructor 0x471cb10 and passes the address at +16 to 0x4674d10.
On a zero return the branch at 0x46be8ec reaches 0x46bf080. It loads
32-bit words from +8 and +12 into esi and edx and calls 0x4675a10 at
0x46bf08b. This is the sole candidate from scanning .text for direct
E8 displacements to the start. Indirect callers remain unmeasured.

FDE 0x12b56d8 covers [0x4675a10, 0x4675b92). The writer compares esi
to 1 at +16. The unequal path at +163 selects tag 14 and skips both
allocations. The equal path requests two 64-byte allocations through
0x64df480. The inner value carries tag 3 with the edx word at +4.
The next box contains tag 19, a pointer to AssetWire at 0x7db4ea,
length nine and the inner pointer. The resulting tag is 15. Both
paths compare length with capacity, grow through 0x64e5f90 on equality,
index by 64 and increment length. The allocation errors, three cleanup
drops and unwind edges are in census.json. No vtable call observed.

## Interpretation and comparison

These operations agree with buffering Option<AssetWire> for B in
serde Content. The driver uses existing User and AssetWire types.
The control uses Option<Unvalidated<u32>> as in the B arm of
src/node115-alt-trading-action-serialize/src/vote_global.rs at the
reference commit. The two symbols are each 386 bytes. Only the
AssetWire version matches the target. Outside the control's own
relocations the bytes at +41, +78, +108, +151 and +183 are 11 in the
control and 9 in the target. The control also points to Unvalidated.
Some stores are to inactive enum fields. No wire significance is
assigned to padding. Other serializers and the shared model are
unchanged. The code does not establish which invalid inputs a parser
accepts or whether the two newtypes produce different final JSON.

Two independent dependency and driver builds give identical records.
337/386 object bytes match raw and 334/334 match outside thirteen
four-byte PC32, PLT32 or GOTPCREL displacements with addend -4.
The linked body passes the same comparison. The checker resolves
the literal, calls, GOT slots and _Unwind_Resume import. It flips a
bit in each byte, checks changed targets for masked mutations and
rejects short and extended candidates. CFI agrees excluding CIE
distance, personality, initial PC and LSDA displacements. All 49 LSDA
bytes from 0x344d5c through the empty exception filter agree.

## Limits and next step

Only the second tuple writer is credited. The first writer is 379
bytes in the node and 531 in this build. Node/build lengths also
differ for malloc (194/178), growth (100/88), Content drop (1005/1079)
and personality (1439/1424). Allocation error and cleanup panic agree
outside relocations as context. Final placement, helper closure,
full component identity and caller equivalence remain open. No gate
change. RE-010-alt-action-serializers
already records 0x4674d10 separately. Next check if the same optional
AssetWire model holds in both MessagePack dispatchers.

## Replay

Run from the Linux x86-64 repository root. Static only. The script uses
the locked RE-010 harness, rustc 1.95.0, ThinLTO, one driver unit,
opt-level 1, argpromotion and checked overflow. Scratch serde inline
attributes and extra Vec users follow the earlier vote packets. These
are code generation hypotheses. The original compiler options are
unknown. See build.sh and offline.log for options, versions and hashes.

```sh
d=research/work-items/RE-005-i3912-vote-global-asset
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l83/c
bash "$d/build.sh" work/l83/d
python3 -B "$d/census.py" --builds work/l83/c work/l83/d
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use fresh directories under work/l83. The c and d runs each build dependencies from scratch.
Initial recording adds --write to the paired check. Initial registration
uses `python3 -B "$d/register.py"` and `make catalogue` after staging.
