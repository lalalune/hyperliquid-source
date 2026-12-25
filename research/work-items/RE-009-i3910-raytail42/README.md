# RE-009 #3910 · Remaining checkpoint visitors and the two empty markers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input is the nine remaining conditional visitors reached from the
[checkpoint field walk](../RE-009-i3910-rayon41/) and one adjacent sibling.
Ownership stays with ABCI. These results cover no new FDEs.

Eight bodies match fully and two retain one four-byte mask each.
[Replay](replay.log) compares 5,087 original and 5,394 revised matching
bytes out of 5,402. Eighty-one of 83 fields have placements. Two were
already equal under an older copy placement and were independently
regenerated from Rust. This is a conditional reconstruction of one link
layout. The first comparison was unsuccessful and is retained.

| FDE start | Bytes | Proposed operands | Exterior evidence |
|---|---:|---:|---|
| 0x141b610 | 35 | 1/1 | Six independent slice writers call the same byte sink |
| 0x2600ae0 | 101 | 2/3 | Adjacent sibling, value followed by an empty tag |
| 0x2600b50 | 101 | 2/3 | Same type shape, second empty-tag descriptor possible |
| 0x262f520 | 579 | 16/16 | Time-map sibling, timestamp constructor, writer and list |
| 0x282bd80 | 346 | 5/5 | Upper projection, option imports, unused constructor and map pair |
| 0x2a1ac50 | 1,057 | 11/11 | Fifteen fields with a unique run of eleven distinct descriptors |
| 0x364d040 | 141 | 4/4 | Stream sibling, two new payloads, shared guard and group helper |
| 0x37146b0 | 1,467 | 14/14 | Independent BolePool field types, local runs and cleanup |
| 0x3d2a000 | 1,314 | 17/17 | Sixteen Locus fields followed by a co-compiled Rayon callback |
| 0x4305850 | 261 | 9/9 | Two callers install the cache at +0x300 and buffered leaves agree |

## First comparison and controls

[The initial pilot](forecast.json) was frozen at
`d051725db0e1be88868e07be99432c99b4464d4fc92d3763755ff308a487d9a2`
before the new comparison. Both fills erase all ten complete FDEs and
reject attempts to decode them. The first pass uses only nine sets of
compiler positions and relocation kinds. It preserves intraprocedural
branches when comparing disjoint candidates. The legacy registrations,
sources and replay scripts already disclosed some answers, including
projections, time and writer families, field loops and Locus. This is
retrospective evidence. No original field destination enters the solver.
Readbacks and the previous candidate enter [measurement](measure.py) only
after the proposal. The displacement is from the end of the instruction
to the final address, including when a former object used a nonzero
symbol addend.

[The pilot](first.log) got 73 of 75 issued operands right, declined five,
and omitted the adjacent visitor. Copying the 347-byte helper from five
other two-field records chose 0x41ae280 incorrectly at 0x2600b50+92.
Reusing the 137-byte callback from the second launcher chose 0x57c3b30
incorrectly at 0x3d2a000+1302. The four width-only BolePool guesses are
recorded as diagnostics. They receive no independent prediction credit.

## Supplementary evidence after readback

* [Two fresh Rust builds](build.log) reproduced both 101-byte visitors
  and the unrelocated 311-byte helper. Moving the tag from +8 to +0
  preserves the eight-byte receiver and shortens each visitor to 97 bytes.
  The twins probe alone cannot distinguish payloads. In the
  [joint probe](../RE-009-i3910-raygroup43/inline.json) only the small
  external-marker build produced the outlined caller and the two upper
  direct siblings' 164-byte shape together. The caller names the helper
  by symbol. Exactly one exterior body matches its 311 bytes at 0x262fd80.
  The three direct-only external probes all match the upper shape.
  The inference assumes the shared compiler context and marker ABI.
* The two remaining +36 operands could select either 0x64531a0 or
  0x64531c8. Their five descriptor words, visit and constructor agree.
  Neither assignment is credited. The comparison keeps both zero fields
  from the compiler and tests both alternatives at each site.
* The [type study](../RE-009-i3910-fieldtypes43/) recovers the six
  flags, two usize values, two f64 values and UsdcNtl field independently.
  All 22 Rust offsets agree with the record projection. Outside users of
  two descriptor runs touch the same typed methods. Twenty such callers
  select one descriptor per type with 4, 11, 2 and 1 references. The last
  is also the sole nested table used by both pvs methods. The wider rule
  fails for three of 37 leave-one-caller-out cases. All three involve
  six-byte constructors. The primitive constructors have 552 bytes and
  the tagged unit constructor has 77. Duplicate global tables remain,
  so a common local placement is an assumption.
* The [Locus study](../RE-009-i3910-locusjob43/caller.json) links the
  1,314-byte source and its +1302 relocation to the named CallbackB
  specialization. A unique 151-byte exterior body at 0x3ddbda0 matches
  the independently placed function. The 16- and 59-slot probes can
  share a callback. Selection requires that this compiler specialization
  survived with a live direct user. Absence of other references alone
  cannot establish that. The distinct upper shape remains a control.

## Replay

Run from the repository root. Python 3.12.14, Capstone 5.0.7 and pyelftools
0.33 were used. Only independent Rust tests ran. The captured node and
analysis executables were read as data.

```sh
d=research/work-items/RE-009-i3910-raytail42
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$d/INPUTS.sha256"
python3 -B "$d/measure.py" | diff -u "$d/first.log" -
python3 -B "$d/verify.py" | diff -u "$d/replay.log" -
# Optional Linux x86-64 source rebuild with rustc 1.95.0
mkdir -p work
out=$(mktemp -d -p work)
python3 -B "$d/build.py" "$out/compiler.json"
cmp "$d/compiler.json" "$out/compiler.json"
```

[The verifier](verify.py) repeats both forecasts with zero and INT3 fills,
checks prior candidates, disassembles source operands and compares all
complete FDEs. The six rebuilt visitor frames and helper frame agree after
normalizing addresses and four trailing CFA zero bytes in the 22-field
object. Raw unwind placement remains separate. All 5,402 source-byte
mutations, 2,592 placed displacement bit changes and 656 alternate operands
are rejected. [The raw comparison](comparison.json) retains the two
negative hypotheses, open fields and original candidate hashes.
