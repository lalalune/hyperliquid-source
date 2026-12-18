# RE-009 #3923 | Inlined history split at 0x2dd0b50

ABCI caller research, shared foundation L1Map logic. Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 5d9d84b7d6. This extends the open comparison in
[history-split-off](../RE-009-node115-abci-history-split-off/README.md).
One complete function, zero raw matches, zero relocation-qualified
matches, one mismatch. No window registration or gate change.

## Observations

The FDE at 0x11a617c covers [0x2dd0b50,0x2dd117e) in ELF virtual
addresses. Calls at 0x2d24598 in 0x2d23610 and 0x2d26f21 in 0x2d25620
both reach that entry. The verifier checks those two sites, without
assuming a complete caller census. The 1,582-byte STT_FUNC produced by
[split.rs](split.rs) agrees at 1,490 raw positions and 1,489 of 1,506
positions outside 19 four-byte object RELA fields. [body.bin](body.bin)
contains the unmodified object function. [compiled.json](compiled.json)
records its digest, the target body digest, calls, relocation fields,
frame bytes, mismatches and controls.

All 17 differing non-relocation bytes fall in the partition search.
At 0x2dd0c0f the target moves the head into RDI and the probe uses RSI.
At 0x2dd0c35 the target loads the key into RSI and the probe uses RDI.
The same exchange explains the index and memory operands in the loop,
including the comparison at 0x2dd0c5e. The empty path at 0x2dd0d1c
also reverses two adjacent XOR zero idioms. Neither path branches into
the second XOR. Both zero EAX and the corresponding index register
and leave the same defined arithmetic flags.

The checker compares the decoded instructions with that exchange only in
[0x2dd0c02,0x2dd0c8a), [0x2dd0d1c,0x2dd0d3e) and
[0x2dd0f75,0x2dd0f86). It checks both branch successors from the
single entry and from all exits at 0x2dd0d3e, 0x2dd0d82 and 0x2dd0f86
in both bodies. Incoming RDI and RSI values are never read before a
full overwrite or departure from the region. At each exit, both values
are overwritten before use or a call. This accounts for the register
choice without changing the byte metric. The argument is local to
these decoded instructions and ordinary control flow.

The CIE and frame program agree after resolving the personality slot,
CIE pointer, initial PC and LSDA address and checking four extra trailing
DW_CFA_nop bytes in the object. The entire 60-byte exception table at
0x2827e8 agrees. All 19 operand roles are checked, including panic text
and the VecDeque and BTreeMap Locations, the latter via a promoted
symbol in a sibling object. The length helper 0x1cd02a0, the collector
0x237bed0 and the local map drop 0x2e020b0 qualify separately. The log
first reports the section-relative drop as unresolved and then resolves
the STT_FUNC after stripping the section prefix. The other tree helpers
0x1cd0ee0 and 0x2444fa0 differ and remain symbol-bound only.

## Inference and limits

The ring appears to split at the first key greater than or equal to the
argument. If the first row of the second slice is below the key, the
entire first slice precedes the split. Adding its length to the second
partition point cannot exceed the ring length. Both halves of a tree
can demote below 32 rows. The equal-width value type is a stand-in.
The checks establish neither the original type nor behavior on an
invalid ring. No vtable access was identified in the compared function.
Link layout, panic and allocator implementations, the two differing
helpers and whole-component identity remain open. The [concrete specialization](../RE-009-node115-abci-history-split-search/README.md)
resolves the parent differences in a subsequent build.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12 and
Capstone 5.0.7. The verifier invokes rustc +1.95.0 --edition=2024
-Copt-level=3 -Coverflow-checks=yes -Awarnings -Clto=thin
-Ccodegen-units=16 --emit=obj --out-dir <temporary> split.rs.
No Cargo dependencies or captured execution.

```sh
D=research/work-items/RE-009-node115-abci-history-inline-split
python3 -B "$D/verify.py" > work/inline-split.log
cmp "$D/offline.log" work/inline-split.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_abci_history_split_off_115.py
```

Two builds agree. The inclusive comparison gives 1,591 bytes and the
24-byte payload gives 1,566. A 31-row cutoff preserves length and adds
differences at offsets 354 and 821. Changing a head displacement, a
zeroing operand or an indexed comparison fails the local check.
Each of the 19 target displacement mutations changes its decoded
destination. The recorded FAIL in [offline.log](offline.log) is the
retained result of the byte comparison.
