# RE-005 #3912 · VoteGlobalAction S field buffering

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4afce5e6d6. How do the three tagged writers handle the S arm,
and which ones share code?

## Target evidence

ELF virtual addresses. Each dispatcher loads Action, VoteGlobal, type
and VoteGlobalAction. Inside the payload a load of S precedes two
pushes of one, a variant call and a field call on the success path.
The payload pointer advances by eight. census.json keeps all three
dispatcher and variant blocks and their FDE bounds.

| Writer | Dispatch site | Payload | S load | Variant target | Field site | Field target |
| --- | --- | --- | --- | --- | --- | --- |
| Pretty JSON | 0x36b0549 | 0x46bd4e0 | 0x46bd7c9 | 0x471d200 | 0x46bd82c | 0x46770d0 |
| Named MessagePack | 0x36b2ddf | 0x46c3d40 | 0x46c410b | 0x471cf80 | 0x46c4197 | 0x4677d30 |
| Owned MessagePack | 0x36b575f | 0x46bae40 | 0x46bb20b | 0x471d460 | 0x46bb297 | 0x4677d30 |

FDE 0x12b5abc covers [0x46770d0, 0x4677272). FDE 0x12b5c80
covers [0x4677d30, 0x4677ef8). Count the latter once. The profile
names follow the dispatchers and the separate CSigner variant packets.
The same callee address on the last two edges establishes actual reuse.

* JSON +33 and MessagePack +40 call 0x459eb40 with Address. Both
  test the returned byte against 28. The JSON error path loads a
  word at stack +8 and the MessagePack path copies 24 bytes to the
  result buffer. Neither enters the allocation on this path.
* Success requests 64 bytes through slot 0x64df480 and checks for
  null. Four 16-byte moves populate the box. Tag 19 and CSigner
  with length seven describe the new wrapper. The lowercase key s
  comes from 0x7d9f8c with length one.
* The vector length comparison at +251 or +274 skips growth on
  inequality. Equality calls 0x43bc0c0 through 0x64e5f98. The
  index is multiplied by five then shifted left four for an
  80-byte entry. Both increment length and have cleanup paths to
  0x46ecd10. No vtable dispatch observed.

## Implementation and controls

driver.rs isolates VoteGlobalAction::S from the existing Rust
model in src/node115-alt-trading-action-serialize. It uses pretty
JSON and named MessagePack independently. The inferred buffering
is a pair of a static key and serde Content. Only one MessagePack
instantiation is needed for the shared field body. Removing the
ContentSerializer H160 method pointer changes the JSON helper
from 418 to 656 bytes. build.sh compiles an isolated serde 1.0.229
copy with field, end, unit and struct variant methods outlined,
exposes private types for the probe and adds a shared vector push
instantiation. The vendor tree stays unchanged.

Two builds with one driver codegen unit, ThinLTO, checked overflow,
opt-level 3 and Rust 1.95.0 reproduce the same objects' selected
text and census. JSON matches 372/418 bytes raw and 370/370 off
relocations. MessagePack matches 410/456 and 408/408 respectively.
Both linked comparisons pass with the same masks. Each mask covers
12 four-byte PC32, PLT32 and GOTPCREL operands with addend -4.
The verifier checks all destinations, literal contents, indirect
slots and the unwind PLT symbol. It checks the error, capacity and
null branches, flips one bit at each byte, detects changed masked
destinations and rejects both shortened and extended bodies.
CIE and FDE agree excluding personality displacement, CIE distance,
initial PC and LSDA displacement. Both 45-byte LSDAs match in full.

## Remaining gaps

The Address, allocation error and panic-in-cleanup helpers match
outside their own relocations. Content drop has 30 differing bytes
off relocations in 1,005 bytes. Growth is 100/88 and malloc is
194/178 bytes (node/build). Their nested bindings, personality,
caller bodies, original build profile and global ELF layout remain
open. No first-party credit or gate change. Next check the HH arm
field at 0x46767c0 and 0x4678210.

## Reproduce

From the repository root with GNU binutils, pyelftools and cached
locked dependencies. Static only. The reader comes from
RE-005-i3912-tagged-order-arms. offline.log uses identical files
staged under work/lane28/fieldpacket. Use fresh directories.

```sh
d=research/work-items/RE-005-i3912-vote-global-s
bash "$d/build.sh" work/lane28/fa
bash "$d/build.sh" work/lane28/fb
python3 -B "$d/census.py" --builds work/lane28/fa work/lane28/fb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the paired replay to regenerate bodies.bin and census.json.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
