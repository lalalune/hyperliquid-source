# RE-001 #3929 · ActionTracker serializers under at2

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference def114e978. Which record does the validator vote map write?
Static ELF VAs and exclusive ends except the two stated file offsets.

## Evidence and ownership

The validator tracker parent at 0x518c8d0 loads at2 from 0x91f36e
at 0x518c992 and calls 0x528a930 at 0x518ca89. Its calls at
0x528ac31 and 0x528acc4 select the two MessagePack writers below.
0x518c690 loads the same key at 0x518c747. The call at 0x518c759
leads through 0x5091720 and 0x5048750 to the call at 0x5048b2d.
The latter selects the JSON writer. The [at2 readers](../RE-001-node115-vote-tracker-map-28023d0/)
support the parent and value assignment.

File offsets 0x5caa57 and 0x5ca8d5 give the serde descriptors for
ActionTracker with four elements and L1VoteStakes with two. The
[earlier tracker study](../RE-008-alt-vote-trackers/) identifies
eti, vtr, qre, sta and vas, qsf respectively. 0x518bdeb takes the
time at +112. 0x518be4f calls the [raw signature tracker](../RE-001-node115-raw-signature-tracker-owner/)
at 0x53706e0 on the base, 0x518be5f reads the flag at +124 and
0x518bef6 advances to +72. The ensuing 0x593de40 writer references
vas and qsf at 0x593debc and 0x593dfc6. The JSON writer addresses
the same time and flag at 0x518c073 and 0x518c137.

Allocation to staking is inferred from the validator tracker holder
and the [stake value](../RE-008-node115-staking-record-writers/).
The [owner table](../RE-001-node115-function-owners/type-owners.tsv)
marks ValidatorL1VoteTracker reviewed for staking. ActionTracker
alone is split, with an action-wire lead and six staking readers.
These callers establish the at2 state context. They do not establish
an original crate path or transfer ownership of the nested methods.

## Implementation and comparison

[replies.rs](replies.rs) uses EpochVote and Standing as local names.
Nested keeps the two field writers separate. Direct derivation initially
inlined them into 1109 and 1549 byte MessagePack bodies. The time is
modeled as chrono directly for the formatting calls and as a Time
newtype for the owned buffer. Without the outlined newtype that body
was 837 bytes. Inner map rows and policy types are layout probes.
[build.sh](build.sh) reuses the RE-009 map source and adds the
[RE-001 marker hint](../RE-001-node115-runtime-config-rmp/) to a
scratch rmp 0.8.15 copy.

| S3 range | Sink | Raw equal | RELA fields | Fixed equal | CFI rows |
| --- | --- | ---: | ---: | ---: | ---: |
| [0x518bd50,0x518bfff) | Fallible MessagePack | 636/687 | 16 | 623/623 | 16 |
| [0x518c000,0x518c2a6) | Pretty JSON | 598/678 | 22 | 590/590 | 12 |
| [0x518c2b0,0x518c5f9) | Owned MessagePack | 794/841 | 15 | 781/781 | 16 |

Two builds agree on all [unlinked bytes](objects.bin). [check.py](check.py)
compares [records](records.json) ignoring only compiler symbol
disambiguators across scratch paths. It checks all four-byte operand
destinations, the three JSON GOT slots and both panic locations. The
JSON root and its tracker callee both measure 678 bytes in one object.
Selecting by size alone failed. Replay uses the .rela.eh_frame
initial-location relocation to select each symbol's own FDE and checks
the decoded relative rows. No root LSDA. Flipping each low bit and
truncating each body by one rejected 2209 controls.

[offline.log](offline.log) records each helper's local and target
lengths and, where aligned, mismatch counts outside RELA. Both nested
JSON writers agree on fixed bytes. All four nested MessagePack
writers differ in length. No callee credit, downstream call closure,
data or whole-ELF identity claim. No gate change. Next compare the
0x53706e0 inner map against the signature tracker implementation.

## Reproduce

Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU
readelf 2.42, rustc 1.95.0. From repository root with the locked
offline RE-007 batch 4 harness. No execution of captured binaries.

```sh
p=research/work-items/RE-001-node115-action-tracker-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/e64a work/e64b; do
  python3 "$p"/check.py --check "$out" > "$out.log"
  diff -u "$p"/offline.log "$out.log"
done
objdump -d -Mintel --start-address=0x518bd50 --stop-address=0x518c5f9 artifacts/node/115/hl-node
```
