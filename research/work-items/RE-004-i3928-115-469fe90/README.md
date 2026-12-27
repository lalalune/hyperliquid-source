# RE-004 #3928 · Where do the two tracker lookups read a tag?

Component staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static ELF VAs.
The staking inventory already assigns this method to staking. The
[original harness](../RE-001-node115-staking-link-confirm/) uses standard
collections. This packet derives their internal tag addresses separately
for each lookup and compares them with a Rust offset model.

## Observations

The FDE at file offset 0xef378c gives [0x469fe90, 0x46a02ea).
[Offline log](offline.log) records selected instructions, bytes and comparisons.
The receiver moves from rsi to r13 at 0x469fea1. NEG followed by JNO selects
compact storage unless the first word is 1<<63 (the sole signed negation
overflow). The second lookup uses an explicit comparison with that same word.

* Tree. Keys start at node+8 with stride 20. The count is a u16 at +230.
  Both loops initialize the value cursor at +211, **advance before testing
  equality** (0x469ff60 before 0x469ff77 and 0x46a0153 before 0x46a016f),
  then test the byte at +232+21*i on a hit. The first probe reads the peer at
  value+1 and +17 (16 and 4 bytes at 0x46a000e and 0x46a001a).
  Descents load a child at +464+8*j.
* Compact. Both calls to 0x4559130 return an index in rdx on the hit path.
  Bounds checks at 0x469ffc0 and 0x46a01b6 use receiver+24. Adding the head
  (+16), then conditionally subtracting capacity once, gives slot s.
  Two LEAs compute s+8*(s+4*s). The tag is at buffer (+8) plus 41*s+20.

## Inference and limits

Eleven 20-byte keys fit from +8 to +228 exclusive, leaving two bytes before
the count. Eleven 21-byte values end at +463 exclusive, leaving one byte
before the children. This supports eleven pairs and twelve child positions
under the existing BTreeMap interpretation. The loops alone do not prove
maximum occupancy, the last edge's allocation, or what occupies the gaps.
The Rust model leaves the prefix opaque. Compact fixtures use capacity 7,
head 6 and indices 0, 1, 6 to check no wrap, exact wrap and later wrap.
These are offset calculations under valid ring bounds. No memory image or
target code runs. Operand extraction checks selected sites, with register
flow reviewed manually. Next check the last child slot against a full-node
split in the insert family.

## Evidence

From repository root on macOS arm64 with Python 3.12.14, Capstone 5.0.7
and installed rustup toolchain 1.95.0 (59807616e), Linux x86-64 target.

```sh
D=research/work-items/RE-004-i3928-115-469fe90
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
python3 -IB "$D/replay.py" | diff -u "$D/offline.log" -
```

Change types: non-ui

Test results: Two identical rustc object builds using the flags in replay.py.
Both lookup sites agree on all eleven entries. Four one-bit mutations of
the value bias, child displacement, compact tag offset and value stride
were rejected after decoding independently of the ELF hash check.

Proof of change: The original object has 1,050/1,114 equal bytes and all
64 differing bytes fall in 16 four-byte relocation fields. Its earlier
inline comparison attempt differed by 18 bytes per the original packet.
The [placed result](../RE-008-i3928-staking-vote-and-link-relocations-final/)
matches 1,114/1,114 with ten fields read from #115. Replay checks both
stored bodies. The new comparison uses no masks and adds no function
coverage. No helper, relocation, vtable, whole-ELF or gate claim.

Runtime logs: [offline.log](offline.log) includes both baseline and new results.
