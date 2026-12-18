# RE-005 #3912 · Can the CDeposit and RateCurve serializers be placed?

Component `action-wire`. Static Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree de52b99cd9 plus the [payload](../RE-005-action-payload-links-24064f0/)
and [frame](../RE-005-action-unwind-2407270/) comparisons.
All endpoints are exclusive ELF VAs. These 12 existing, non-reused
[RE-010](../RE-010-alt-action-serializers/) bodies are disjoint from the
75 earlier payload writers. They have plain zR frames without LSDAs.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

| Start | Rust type | Raw equal before | After / size | Masked fields |
| --- | --- | ---: | ---: | ---: |
| 0x23bd710 | ValidatorSignature | 184 | 198 / 204 | 2 |
| 0x23cb720 | ValidatorSet | 293 | 312 / 320 | 2 |
| 0x23cc770 | RateCurve | 664 | 711 / 711 | 0 |
| 0x23cca40 | RateCurve | 336 | 382 / 382 | 0 |
| 0x2406120 | CDepositAction | 903 | 964 / 964 | 0 |
| 0x2415ec0 | Abstraction | 406 | 434 / 457 | 6 |
| 0x241b6b0 | GroupingSerde | 1152 | 1232 / 1257 | 7 |
| 0x25e2390 | CancelByCloidAction | 448 | 460 / 480 | 7 |
| 0x25e2880 | CancelByCloid | 571 | 598 / 605 | 2 |
| 0x25e2cf0 | UpdateUserLeverageAction | 849 | 890 / 897 | 2 |
| 0x25e4490 | UpdateIsolatedMarginAction | 847 | 888 / 897 | 3 |
| 0x25e5460 | Cancel | 538 | 562 / 568 | 2 |

CDeposit [0x2406120,0x24064e4) ends 12 bytes before the first earlier
writer. FDE 0xd090dc references CIE 0xca6ed8. The disassembly in
[offline.log](offline.log) shows calls at 0x240618c and 0x24061a4 to
0x25e8bf0. Seven later calls reach 0x231e050. The references at +324
and +424 resolve to 0x2631340 and 0x2674b80 using four witness sites
each. Those two destinations lie outside this lane and are recorded
only as edges. The two RateCurve instances have different extents and
separate frame records at 0xd07788 and 0xd077c8.

## Implementation and controls

[place.py](place.py) checks every complete compiler body, ordered field
list and referent against RE-010 before collecting its full symbol
alternatives. [symbols.json](symbols.json) preserves them per build.
[objects.json](objects.json) records each object digest, full function
symbol and unplaced CIE and FDE. [comparison.json](comparison.json) lists
the raw target frames, difference offsets, source offsets in
[placed.bin](placed.bin), peer sites, predictions and residual masks.
Frames are compared after placing only their CIE distance and initial PC.
The 42 object instances are alternatives. Their 168 corruption controls
shift both pointers and flip a range bit or an instruction bit.

For the first seven writers use the earlier 75 as witnesses, using their
unlinked inputs. For each of the last five use only the other four.
The latter writers use a different pool. In exploration `asset` at
0x25e2880 +79 was predicted as 0x5ed274 from the first group, but this
writer uses 0x5f14ae. Two peers in the second group predict that address.
Local page uniqueness alone also gave 0x5f14ef for `ntli` at 0x25e4490
+372. The LEA at 0x25e4601 selects 0x45a058. In this second group
a literal without a peer must be unique across .rodata, so this field
stays masked. The grouping was informed by these negatives.

The peer algorithm requires agreement among observed sites sharing
a possible full symbol in one build, or the same literal. Missing
witnesses cast no vote. The first group retains the earlier literal
page rule. Table candidates must reproduce all arm offsets. Each
prediction is unchanged after filling the held text with ff. Only
four-byte compiler fields receive S − P − 4. Each destination shifted
by one fails, as does one flipped opcode per writer. RE-010 tests
include wrong extents and table arms. These are correlated placement
checks within known groups.

## Reproduce

For clean builds use the [original RE-010 Rust inputs](../RE-005-action-payload-links-24064f0/README.md#reproduce)
from 9ec94ebe8c. The newer separate-unit harness changed the objects.
Replay the recorded comparisons in the current tree.

From the repository root, Linux x86-64, Python 3.12, rustc 1.95.0.
The pinned RE-010 harness builds locked offline through its fixed path
with four jobs, target x86_64-unknown-linux-gnu, ThinLTO, opt-level 3,
overflow checks and save-temps. Use fresh directories. The default
six-unit and inline-maps four-unit builds cover ten writers. Adding
inline-maps at seven units covers both 897-byte writers.

```sh
d=research/work-items/RE-005-action-writer-frames-2406120
python3 -B "$d/place.py" --build work/frames-a
python3 -B "$d/place.py" --build work/frames-b
python3 -B "$d/place.py" --objects work/frames-b/{DEFAULT6,INLINE4,INLINE7}
python3 -B "$d/place.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2406120 --stop-address=0x24064e4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x25e45f0 --stop-address=0x25e4630 artifacts/node/115/hl-node
python3 -B -m unittest tests/test_alt_action_serializers_115.py
make verify catalogue-check
```

## Results and limits

131 fields placed (110 PLT32, three GOTPCREL, 16 literals, two tables).
7,191 to 7,631 equal text bytes of 7,742. Three raw, nine qualified
only. All 820 frame bytes agree after placement. No new windows, twin
credit or gate change. The 33 residual fields, nested helper bodies,
GOT and vtable identity, complete linked data and component denominator
remain open. Next check both unresolved ValidatorSignature calls at
+127 and +158 against the 0x245adf0 field specialization.
