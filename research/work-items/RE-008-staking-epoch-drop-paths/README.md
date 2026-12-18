# RE-008 #3928 · Two CStaking EpochTracker drop paths

Staking. Static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs and all function comparisons use entire FDEs.
Follow-up to the [JSON visitor](../RE-008-staking-cstaking-json-map/).
Do the compiled cleanup paths still agree when we follow their own
callee symbols through the map, deque and set drops?

## Evidence

The 0x1d793e0 visitor calls 0x1d95f80 four times and 0x1d9de50
four times. records.json includes those E8 bytes, their PCs and the
corresponding object sites. The outer caller remains unequal. The
two inferred root types follow the parent packet. Here we change
the library to nine and eleven codegen units and retain iteration over the
Round to signer set map. Both roots come from the same build.
Each traversal follows the compiled symbol at every PLT32 field and the
actual target displacement, stopping at the import or a failed body.

| Root | Target | Compiled role |
|---|---|---|
| Validator stakes 0x1d95f80 | 0x247c020 | Round tree drop, including 0x2443690 iterator step and 0x24344c0 guard |
| | 0x24398e0 | Value drop called by tree and guard |
| | 0x24fed70 | Deque of Round and CValidatorStakes, cleanup guard at 0x24b1570 |
| | 0x24aaaa0 | Pair drop from both deque paths |
| | 0x1db3b50 | Current value drop on normal and unwind edges |
| | 0x246e590 | Tree drop for validator to Stake |
| | 0x2428250, 0x246e3a0 | Set cleanup through distinct 139-byte helpers |
| Both | 0x2447f90 | Set iterator step reached through multiple compiled names |
| Jailed signers 0x1d9de50 | 0x24ffd40, 0x24b29e0 | Deque of Round and set, and its guard |
| | 0x2483b90, 0x2441210 | Round tree iterator drop and iterator step |

This connects the [entry](../RE-009-node115-abci-history-iterator-cleanup/)
and [pair](../RE-009-node115-abci-history-pair-cleanup/) layouts to
specific branches in the staking specialization. It does not make these
shared bodies exclusively staking code. The 216-byte entry reads
the capacity at +16. The pair reads it at +24, consistent with an
eight-byte Round. Swapping the entry into the pair comparison fails.
The entry does fit the current-value mask, but +0xc6 resolves to
0x2428250 in the entry and 0x246e3a0 in the current value. Both
set drops have identical object code. Their linked bytes differ.

## Resolving the current-value drop at 0x1db3b50

In the four-unit control the symbol actually referenced by 0x1d95f80
for 0x1db3b50 differs from the local LLVM copy reached through the
tree. Both have length 216. At +0x14 the object uses JO to +0x2e,
placing the allocator call at +0x26 before the tree call at +0x32.
The target uses JNO to +0x21, puts the tree call at +0x1a and the
allocator call at +0x31. Both JAE exits and both unconditional exits
land at +0x37. From +0x37 onward the bytes agree outside the object
fields. No shared mask or credit for that rearrangement.

With nine codegen units the actual referenced symbol now has JNO
and matches all 216 bytes after placement. Its children at 0x246e590,
0x2447f90 and 0x246e3a0 agree outside their own fields. The 262-byte
deque drop and its children still agree. Both validator builds have
the same 25,717-byte visitor and the same four call offsets.
Adding the Round map iteration gives a 25,512-byte visitor with
four calls to each drop. The target visitor measures 25,145 bytes.
The validator traversal has the same 13 bodies in both nine-unit
configurations. The signer traversal reaches seven addresses, two
of which also occur in the validator traversal.

## One conflicting symbol placement

The nine-unit build with Round iteration matches each path separately.
Combining the paths exposes a conflict. The object uses one defined, hidden global
drop_in_place symbol for BTreeSet of CValidator in both fields. Both relocations
use the same symbol record in the same object. Substituting either
destination at the other call site fails the signed displacement check.

| Caller | Field | Target destination |
|---|---|---|
| Entry 0x24398e0 | +0xc6 | 0x2428250 |
| Signer tracker 0x1d9de50 | +0x135 | 0x246e3a0 |

Their identical object bytes explain why checking each edge in
isolation misses this distinction. The verifier requires this exact
conflict and checks all other repeated callee names against a single
address per name. The placement check uses the destination on each
edge as observed in the target. This build cannot place all symbols
consistently across both paths.

## Consistent placement with eleven codegen units

With eleven units and the same source, the 0x1d9de50 field now uses
the BTreeMap drop for CSigner and SetValZST. The entry retains the
CValidator set drop. All code, call offsets within the parent and
observed destinations agree with the nine-unit Round iteration
comparison. Each repeated function symbol now has just one address.
Multiple symbols still share target bodies. The target determines the
placement, so the comparison does not independently predict addresses.

The first eleven-unit build has one unwind difference. The FDE for
0x2483b90 sits last in its object's .eh_frame. It takes 84 bytes
versus 80 at 0x11122c0. After the header and pointer fields the
59 target CFI bytes match, followed by four extra DW_CFA_nop bytes
in the object, consistent with eight-byte section alignment. The
verifier tests this exact difference and records both raw FDEs.
The 16-byte table at 0x21e334 agrees. No other padding is allowed.

Retaining iteration over the Hash32 to Proposal map as well as the
Round map removes the four extra bytes. This last configuration has
consistent callee placements, all 822 CFI bytes and all 448 LSDA
bytes in the same build. The comparison includes both normal and
cleanup paths. It does not establish the original compiler options
or the original proposal key type.

Each FDE in the proposal build also points back to a matching CIE.
The zR CIE at 0xca6ed8 agrees raw. The zPLR CIE at 0x103d604 agrees
after placing its one PC32 field at +19. Its encoding byte 0x9b
selects an indirect, signed PC-relative pointer. The object's
DW.ref.rust_eh_personality cell has a single absolute relocation
to rust_eh_personality. The target points at 0x64efa28, relocated
to 0x5cad7b0. A displacement calculated from the end of the field
fails. This checks the reference only.

## Implementation and controls

Two fresh builds per profile agree. All 18 distinct FDEs agree
outside fields in each Round iteration build, covering 7,528 bytes, 7,121
raw equal and 7,100 equal outside 107 four-byte fields. This uses 16
distinct object byte strings. Repeated addresses, aliases and the
four-unit control add no bytes. Every address already has a
catalogue entry. No registry or gate change.

The verifier checks instruction boundaries, signed PC-relative fields,
raw bodies, truncation, shifted starts, unmasked mutations and a masked
flip that breaks placement. PC32 data at 0x642fba8 and 0x642fc20
resolves to the Rust navigate.rs path at 0x43a956 with line/column
600/48 and 198/39. GOTPCREL fields resolve through slots 0x64df4a0,
0x64df4c0 and 0x64df830. The PLT jump at 0x63f0a50 goes through
0x64ee178 with a JUMP_SLOT for _Unwind_Resume. The 822 CFI bytes
and 448 LSDA bytes agree in the nine-unit build. No direct vtable
references were needed. Linked placement uses target addresses.
Allocator and panic implementations, dynamic binding, the personality
implementation, original type identities and execution remain
open. Next isolate the extra clock cleanup edges in the outer visitor.

## Reproduce

Run at repository root on Linux x86-64 with rustc and cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Reuse the parent
objects or pick fresh names. The locked offline state probe uses four, nine or eleven
library codegen units, release ThinLTO, import limit 95, saved objects
and no final link. No captured or candidate program runs.

~~~sh
p=research/work-items/RE-008-staking-epoch-drop-paths
build=research/work-items/RE-008-staking-cstaking-json-map/build.sh
UNITS=11 PROPOSALS=1 bash "$p/build.sh" r29t rounds
UNITS=11 PROPOSALS=1 bash "$p/build.sh" r29u rounds
UNITS=11 bash "$p/build.sh" r29r rounds
UNITS=11 bash "$p/build.sh" r29s rounds
bash "$p/build.sh" r29p rounds
bash "$p/build.sh" r29q rounds
bash "$p/build.sh" r29m
bash "$p/build.sh" r29n
bash "$build" r29d
bash "$build" r29e
python3 -B "$p/verify.py" work/json5/r29{p,m,d,r,t,q,n,e,s,u} >work/trees29.log
cmp "$p/offline.log" work/trees29.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1db3b50 --stop-address=0x1db3c28 artifacts/node/115/hl-node
~~~

Use --write to regenerate records.json, including the unplaced
compiler bytes, complete field lists and the failed target body.
