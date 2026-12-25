# RE-010 #3920 | DEX membership miss and payload cleanup

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component dex-registry. Base 5930e71f222467b8d53c9ce04b437989bbb4459a.

## Evidence

The prior handler-tables result stopped at destinations. Here its exact
log is replayed before following the four miss entries in the 4040-byte
FDEs at linked VAs 0x2c4d2f0, 0x55b8420 and 0x55b93f0. See target.log
for decoded bytes and calls. At +0x5fd AL zero branches to +0x700,
writing word 0x36 at output +16 and byte 15 at +0. The table at +0x719
uses selector minus three. Offsets below refer to stack payload +0x150.

| Selector | Destination | Condition for release | Pointer and byte count |
|---|---|---|---|
| 3 | +0x729 | qword +8 nonzero | +16, qword +8 times 16 |
| 4 | +0xcac | qword +8 signed positive | +16, qword +8 times 4 |
| 5 | +0xe5b | qword +0 nonzero | +8, qword +0 times 56 |
| 5 continued | same helper | qword +24 neither zero nor bit 63 alone | +32, qword +24 times 32 |
| 6 | +0xc8e | qword +8 nonzero | +16, qword +8 |

Arms 3, 4 and 6 converge at +0x1e6. Arm 5 includes nonnegative first
words and passes the payload address at +0xe5b. Its direct call at
+0xe63 reaches 0x2c9a9e0 in the first handler and 0x5636640 in both
others. NEG sets OF for the minimum signed value and clears CF for zero.
JO then JAE skip the tail release in those cases. All flags arguments
are zero. The common subsequent cleanup at +0x94e is excluded.

## Implementation and comparison

Before this check the catalogue's node115-harness-rematch-01-2c9a9e0
label reported an unidentified drop with zero of two agreeing references.
The alternative witness here is the existing linked Rust OrderAction
drop symbol from RE-005-node115-wire-high-order-drop at source VA 0x6a750.
The packet reuses its verified 61 bytes and recorded source RELA and GOT
metadata. It does not rebuild that linked image. Both target FDEs were
compared in full, [0x2c9a9e0,0x2c9aa1d) and [0x5636640,0x563667d).
Raw agreement is 53/61 and 55/61 respectively. Each agrees at 53/53
outside +24..28 and +55..59 exclusive, the two R_X86_64_GOTPCREL
operands for _rjem_sdallocx. Each target displacement independently
reaches 0x64df4a0 whose RELATIVE addend points at 0x635de30. The
allocator FDE hash agrees with the witness record. Source displacements
agree with the recorded source GOT. All 122 single-byte mutations failed,
including changes inside the fields. No new registration or gate.
For controller review, retain this alternative reference binding at
0x2c9a9e0 without adding coverage. Same cleanup does not uniquely identify
the original Rust type or establish allocator internals or unwind identity.

Independent src/node115-dex-registry-user-switch/tests/miss.rs reports
release arguments through a callback. It never dereferences a fixture.
All 49 target-derived traces and the unsupported-selector test passed.
Extreme words are arithmetic controls only. No valid allocation or wire
input implied. Only the prior linked witness is used for byte comparison.
An exploratory generic Vec and Option<Vec> drop yielded 56 bytes with
a signed JLE, so it was excluded from the 61-byte comparison.

## Reproduce

From root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). Static target only.
The dependency-free Rust test uses no Cargo resolution.

~~~sh
d=research/work-items/RE-007-i3916-dex-user-switch
p=$d/miss-cleanup
mkdir -p work/i3920
sha256sum -c "$d/handler-tables/MANIFEST.sha256"
(cd research/work-items/RE-005-node115-wire-high-order-drop && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" >work/i3920/miss.log
cmp "$p/target.log" work/i3920/miss.log
rustc +1.95.0 --edition=2021 -O --test src/node115-dex-registry-user-switch/tests/miss.rs -o work/i3920/miss-test
work/i3920/miss-test
sha256sum -c "$p/MANIFEST.sha256"
~~~

Next check which successful selector paths transfer ownership before
the alternative cleanup table at +0xc71.
