# RE-001 #3914 · A shared MessagePack pair in the L1 vote trackers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Source base 0318ee0d63e. Static analysis of the
pinned ELF. Only independently built Rust using licensed dependencies
runs natively.

## What is the unresolved 471-byte helper?

The [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
left 0x41c25b0 without an owner. Four UniqueKeyState writers reach
the same tuple implementation. The [23 decoded edges](records.json)
include six calls to the helper. In the buffered writers, the six
edges across the four callers include two for the temporary vector path.
On the exact-size rings here the buffered writers use their own inline
pair and pass their second element through 0x41d00e0 to 0x367a9f0.

| UniqueKeyState | Sequence writer | Pair calls relative to sequence | Tested output |
| --- | --- | --- | --- |
| 0x367db10 | 0x41394c0 | +0x17b, +0x215 | Vec |
| 0x367f830 | 0x4148b10 | +0x17b, +0x215 | Vec |
| 0x367f100 | 0x41359c0 | +0x2ae | buffered |
| 0x3683170 | 0x4142310 | +0x2ae | buffered |

In [0x41c25b0,0x41c2787) the first element uses a 66-byte buffer,
32 input bytes and a false leading-zero suppression flag through
0x64e4d08 to 0x2eabb50. The second goes through 0x41cfd50, whose tail
at +0xe2 enters 0x367a450. That body writes vks and hvs. The two sequence
writers step by 104 and 96 bytes. Each hands off a pair with a fixed
hexadecimal key of 32 or 20 bytes respectively, followed by a 72-byte
record at +32 or +24. Both second elements go through 0x41d2290 to
0x46e1690. It writes r, s, v, with two minimally encoded integers and a
byte. This explains the row sizes previously modeled by B104 and B96
with a unit value. The tracker identities and original Rust newtype
names remain open.

## Compiler check and control

[The probe](pair.rs) instantiates serde_core's borrowed pair through
L1Map. It uses the existing Hash, H160, Signature and map implementations.
The added Proposal wrapper and extra serialization roots are build
choices. Rust 1.95.0, 16 units, checked arithmetic, ThinLTO, import
limit 100, inline threshold 500. An earlier build with the proposal
pair's address taken used an indirect input and produced 478 bytes.
Sharing the second element writer with another map permits the scalar
arguments seen here. The [complete symbol](pair.bin) agrees in 442
of 471 raw bytes and all 435 outside the nine four-byte compiler fields.
Six PLT32 and three GOTPCREL fields have addend -4. The original
destinations, symbol roles and sizes remain in the records. No operand
is placed from the node. CIE, CFA program and four exception sites
agree. Every fixed-byte flip fails. See [offline.log](offline.log).

The control moves the wrapper to the voter key and changes the
serialization roots. The voter/signature pair produces the **same**
unlinked code, field positions and unwind record. The second element
call at field +0x10f distinguishes them. The probe reaches an 856-byte
ValueState writer, the control a 643-byte Signature writer. These sizes
differ from the node's 862 and 860 bytes. The target element and
end helpers also differ in size from the compiled callees. This is one
generic Serde body under R2, foundation/vendored-crates. It contains
no tracker-specific field names or application record implementation.
No new first-party window, callee identity, linked-image or gate claim.

## Behavior and reproduction

[The interpreter](replay.py) compares every output byte to
[80 Rust encodings](encoded.txt) from [data.rs](data.rs). The fixtures
combine zero through three proposals and up to three rows per voter map,
both Q and N, compact and named fields, zero and nonzero high limbs,
and recovery bytes across 127 and 128. Each encoding runs through four
entry points, two ring layouts and three byte modes. The 1,920 writes
agree across 1,481,472 bytes and preserve input memory. Altering either
0x92 tuple marker affects the complementary byte modes shown in
[replay.log](replay.log). Output uses preallocated memory and a byte-copy
model. No real files, growth, I/O errors or tree traversal are tested.

From the repository root with Python 3.14.10, Capstone, pyelftools and
the locked Rust dependencies, use a fresh output directory per build.
The two object builds share dependencies. Registration used
`python3 -B "$p/register.py" --write` followed by `make catalogue`.

```sh
p=research/work-items/RE-001-i3914-tracker-pairs-115
d=$(mktemp -d work/track-pair.XXXXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/check.py" --build "$d" >"$d/offline"
cmp "$p/offline.log" "$d/offline"
python3 -B "$p/replay.py" "$d/encoded.txt" >"$d/replay"
cmp "$p/replay.log" "$d/replay"
python3 -B -m unittest discover -s tests -p test_l1_shared_tracker_pair_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
