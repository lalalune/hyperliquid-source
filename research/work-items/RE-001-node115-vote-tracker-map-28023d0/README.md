# RE-001 #3906 · Validator L1 vote tracker map readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 22c9ce3164. Which key and value account for the
304-byte rows in the three sequence visitors reached from the tracker?

## Evidence

The [foundation owner inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
calls these duplicate-key map readers. ELF VAs and half-open .eh_frame
extents below. [votes.py](votes.py) verifies the calls in each FDE.

| Access | Call site | Visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| JSON array | 0x2d60be1 | 0x27d8c40..0x27d8fe0 | 850/928 | 848/848 |
| MessagePack array | 0x19e6ad3 | 0x28023d0..0x280286d | 1094/1181 | 1093/1093 |
| Copied byte sequence | 0x19e6de8 | 0x2803b80..0x2804032 | 1103/1202 | 1102/1102 |

The two enclosing tracker readers at 0x1b8fc60 and 0x1ee5cf0 load
`prune_bucket_guardat2activehcstruct ValidatorL1VoteTracker with 4 elements`
at 0x1b90916 and 0x1ee65e1. Calls at 0x1b90268 and 0x1ee61ed reach
0x19e68f0 and 0x2d60af0. The former calls 0x27c65a0 at 0x19e6a25
on another arm. That reader loads `ValidatorL1VoteAction` at 0x27c668c
and calls the same builder 0x2dacaf0 at 0x27c690a. At 0x2dacb39 the
builder advances 304 bytes before calling 0x2e46e50 at 0x2dacb4a.

At 0x28023ea the hint cap is floor(1048576/304) = 3449. The error
cleanup at 0x280275f drops the key at the row base, then uses +176
for the value and +304 for the next row. All three visitors reference
`duplicate key` at 0x5f7454 and the grow slot 0x64e6888 pointing to
0x43bd0f0. The copied byte arm references serde_core de/value.rs at
1096:17. These observations support the at2 attribution. The fields
of the key and tracker and their ordering remain a model.

## Implementation and comparison

[The probe](src/lib.rs) instantiates the wave5 SmallMap with the
[RE-008 state types](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs).
Using their derived ordering retains the nested outcome operations.
Ten codegen units gave byte, JSON and array visitor lengths of
1138, 880 and 1133. Five gave 1183, 880 and 1133. Six reproduce
all three target lengths.

Two clean builds give three distinct relocation-qualified comparisons,
3047/3311 raw bytes and 3043/3043 outside 67 four-byte PC32, PLT32
or GOTPCREL fields with addend -4. No complete raw matches.
[census.json](census.json) records the body digests, every displacement
and destination, CFI and 280 matching LSDA bytes. The comparator uses
the [level packet](../RE-001-node115-spot-levels-27ccc70/levels.py)
to check the operands. Changing an opcode, the capacity cap, the value
offset or the stride fails. A redirected builder passes masking but
fails the destination check.

All three element readers, key cleanup 0x23114c0, pair cleanup
0x2777740 and 0x22fea60 and vector cleanup 0x2779870 compare equal
outside fields. The two pair calls reuse one compiled definition.
These helper checks and the alternate map arm receive no registry credit.

## Reproduce

From the repository root on Linux x86-64, the script prints the versions,
builds the locked probe twice offline with rustc 1.95.0, ThinLTO and
overflow checks, and replays both static comparisons. No target or
probe execution.

```sh
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
bash "$p/check.sh" >work/vote-tracker-map.log
cmp work/vote-tracker-map.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

[offline.log](offline.log) retains the 212-byte ActionTracker drop
versus 332 at 0x230e990 and the 1024-byte builder versus 572 at
0x2dacaf0. The grow body remains unresolved. Next isolate the equality
call 0x2e46e50 with a separately rooted comparison of two actions.
Full helper, data, vtable, CIE/personality and whole-ELF identity
remain open. No gate change.
