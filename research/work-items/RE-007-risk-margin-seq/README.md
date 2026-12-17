# RE-007 #3916 · Borrowed MarginTable sequence at 0x2231320

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk research allocation. Source reference a7df884b2f plus the adjacent
[pair comparison](../RE-007-risk-margin-pair/). Does a borrowed map iterator
explain the 72-byte state and both ways of serializing a key and table?

## Reproduce

Use Python 3.12, pyelftools 0.33, Capstone 5.0.7, GNU binutils 2.42 and
rustc 1.95.0 from the repository root on Linux x86-64.

```sh
p=research/work-items/RE-007-risk-margin-seq
python3 -B "$p/verify.py" --variants
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -dw -Mintel --start-address=0x2231320 --stop-address=0x2231767 artifacts/node/115/hl-node
```

Export used `--write --variants` and captured stdout in [offline.log](offline.log).
Registration uses `python3 -B "$p/register.py"` and `make catalogue`.
The verifier builds temporary copies of the existing locked
[risk crate](../../../src/node115-risk-margin-table-serde/) under work/
using the pair packet's build preparation. It uses offline Cargo, two jobs,
16 CGUs, optimization level 3, overflow checks, ThinLTO, v0 names and saved
objects. The jemalloc shim supplies an ABI. No captured program ran.

## Observations

The complete FDE covers ELF VA [0x2231320,0x2231767), file offsets
[0x2230320,0x2230767). Decoding [0x2923f90,0x292426e) finds the incoming
call at 0x29241ac. This caller check is bounded. At +26 a tag of 2 selects
the sum of two pointer spans divided by 72. Otherwise the length comes
from +64 in the iterator state. The code copies 72 bytes. A length that
does not fit in 32 bits leads to a 128-byte allocation. The inline row
path advances by 72 and passes addresses separated by eight bytes.
The alternate path calls 0x238ba20 and consumes RAX and RDX.

At 0x22315ae the buffered writer calls 0x2290d80. Success leads to a
checked 32-bit count increment. At +676 the maximum count branches to
+1025, where a Location points to rmp-serde/src/encode.rs at 525:17.
The vendored source at that position increments buf.elem_count.
The target path has 61 bytes and the build path has 23. Only the suffix,
line and column agree. In the direct path the code calls 0x25e9c70,
0x274e5a0 and 0x22997f0 for key, table and tuple completion. Both paths
can reach the sequence finalizer at 0x227e2e0.

## Inference and build controls

[rows.rs](rows.rs) uses a borrowed deque or BTreeMap iterator over u32
keys and MarginTable values. This specializes rmp-serde 1.3.0 collect_seq
for FallibleWriter. The source names and original inlining policy are
inferred. The unchanged dependency build measures 1,984 bytes. Keeping
Tuple::end out of line gives 1,111. Inlining UnknownLengthCompound::from
moves serializer loads after allocation. The final build also keeps the
byte-mode fallback header out of line through a Rust forwarding function
in the temporary rmp 0.8.14 copy. The initial header and other users keep
the original implementation. These changes leave the checkout's vendor
sources intact.

Two clean builds reproduce [sequence.bin](sequence.bin) and its operand
records. The local section referenced at +655 holds the complete 320-byte
pair from the earlier comparison in the same object. The five pair fields
are checked again against their symbol roles including the forwarding
function at +84. This packet counts only the sequence. The pair and
0x2238170 receive no additional credit.

## Comparison and limitations

One relocation-qualified vendored dependency, 1,040/1,095 raw bytes equal
and 1,031/1,031 equal outside 16 four-byte RELAs. [records.json](records.json)
lists ten PLT32 fields including unwind, five GOTPCREL calls and one PC32
Location. The verifier checks actual node destinations, four GOT slots,
the Location relocation, the unwind import and the direct FDE sizes.
All 16 interpreted CFI rows and the 33-byte LSDA at 0x20509c agree. The
object adds three zero alignment bytes. Negative controls reject all 16
retargetings, five non-field changes, truncation, a missing relocation
and an incorrect addend.

This is a caller comparison. The fallback symbol at +608 and normal
header calls at +170 and +732 all resolve to 0x25e7940 in the node.
Their independent link identities remain open. The tree iterator, integer
writer and tuple finalizer have different extents in this build. Equal
extents alone establish no callee identity. Allocator implementations,
transitive data and vtables, raw CFI encoding, whole-ELF linking and
runtime behavior remain open. No gate change. Next compare the caller's
iterator construction at 0x2923f90 against the two observed layouts.

## Same-build callee checks

[helpers.json](helpers.json) records the original object fields and hashes
for three equal-size callees. The +608 fallback is a five-byte E9 jump
in the object, with one PLT32 field at +1 targeting the very symbol at
+170 and +732. No equivalent standalone jump is required by the observed
node call sites. This remains a link difference.

| Node VA | Role | Raw equal | RELAs | Outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x25e7940 | array header | 687/713 | 7 | 685/685 |
| 0x274e5a0 | table | 751/850 | 25 | 750/750 |
| 0x227e2e0 | finish sequence | 417/446 | 8 | 414/414 |

These comparisons reuse the same build as the sequence and the pair.
The verifier reads each node body from its .text mapping after checking
the corresponding FDE. It does not register these helpers again or
validate all of their outgoing references.

## Field attribution

The [PerpMeta probe](../RE-004-i3908-assets-rmp-serializers-wave3/)
models this field as opaque 72-byte rows. In the caller the named path
loads RSI at 0x292408a (`48 8d 35 ef bc cd fd`) and EDX at 0x2924091
(`ba 1a 00 00 00`). The selected 26 bytes at 0x5ffd80 read
`marginTableIdToMarginTable`. After this key the load at 0x29240a8
uses object offset 0x30. The deque path at 0x2924153..0x292416b
scales indices by nine and then eight before setting R8D to 2.
The common stores at 0x2924171..0x29241a1 construct nine stack words.
RDX receives RSP at 0x29241a6 for the call at 0x29241ac. Together these
bind the new typed sequence comparison to that particular field.

```sh
objdump -d -Mintel --start-address=0x2924083 --stop-address=0x29241b1 artifacts/node/115/hl-node
objdump -s --start-address=0x5ffd80 --stop-address=0x5ffd9a artifacts/node/115/hl-node
```
