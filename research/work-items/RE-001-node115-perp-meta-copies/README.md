# RE-001 #3929 · Three copies of the 96-byte metadata receiver drop

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Static analysis only. Reference 7d6b824a752ef90a868438a85a7b3ec62036a9b6 plus the bound-fields, leaf-receivers and record-drops packets.
Scope is shared rust-core and rust-alloc glue reached through the ABCI root. No component gate change.

## Evidence

The [field visitor](../RE-001-node115-bound-fields/README.md) at 0x4504270
loads descriptor 0x648dee8 at 0x4504286. Its first three pointer slots bind
0x44e13c0, 0x3d1c950 and 0x3d1c8f0. Of the nine physical starts below,
only 0x44e13c0 is the destination of an ELF relative relocation.
The +24 visitor gives field offsets 0, 80, 48, 88, 24. Their descriptor
sizes are 24, 8, 32, 8, 24. Non-null drops are 0x3d139c0, 0x3cf6740,
0x3d09a70. The middle drop at 0x3cf6740 and the complete receiver at
0x44e13c0 both bind the same two collection helpers.

| Parent | First drop | Second at +96 | Third at +328 |
|---|---|---|---|
| 0x302d8a0 | 0x3026520 | 0x302cd20 | 0x302c6a0 |
| 0x3f40580 | 0x3f39080 | 0x3f3f930 | 0x3f3f360 |
| 0x44e2fc0 | 0x44e13c0 | 0x44e28e0 | 0x44e2170 |

These 679-byte caller FDEs call the three methods at +14, +23 and +35.
Six 881-byte callers have the same prefix structure. Their first drops
have length 286. The [clearinghouse sequence](../RE-007-risk-clearinghouse-sequence/README.md)
left a 556-byte substitute against 0x189e700 and 0x3026520.
The two shapes here match both. The PerpMeta name is inferred from
those exit paths and the repeated field order. Neither matching bytes
nor a common descriptor implies a unique source type.

## Implementation and comparison

[slot.rs](slot.rs) models a vector of 32-byte rows with one buffer, two
opaque words, a deque or B-tree map and a final buffer in visit order.
Rust places the two words at +80 and +88. The outer map row stride is
72 bytes and the inner row stride 40. String, word and key types stand
in for layout and destruction. Taking the two consuming iterators' drop
addresses changes which helpers are outlined. With 16 CGUs, exposing
them produces the 376-byte body. Omitting them gives the 286-byte form.
Four CGUs with both addresses gives 491 bytes and fails the extent test.

[check.py](check.py) checks the ELF digest, descriptor, receiver offsets,
caller prefixes, full STT_FUNCs against all 195 and 110 equal-size FDEs,
and each ordered set of references. Of 195, three match outside ten
four-byte RELA operands each. Each has 337/376 bytes raw equal and
336/336 fixed equal. All three call 0x458ea60 and 0x393dd50 and share
the same compiled body. Count each disjoint physical interval once,
one fixed-byte family and one destination set. Of 110, six match,
one family with two distinct destination sets. They are already covered
by harness-rematch-05 and receive no further registration.

For the receivers only GOTPCREL allocator fields and PLT32 drop and resume fields with -4
addends are masked. The allocator slot resolves to 0x635de30.
One-bit changes of a fixed byte and each destination field are checked.
The latter still pass masked comparison and must change the binding.
Each frame checks its range, LSDA, CIE and CFA instructions, allowing
zero padding and symbolic personality versus 0x5cad7b0. Shortening
the frame is rejected. [census.json](census.json) records frames, raw
differences, calls, symbols, parents and the 286-byte object. [bodies.bin](bodies.bin)
holds the shared 376-byte body followed by the two new helpers. [offline.log](offline.log) records peer
counts and results for both builds.

The shorter shape's two BTreeMap and two VecDeque helper targets also
match outside the recorded fields, 252 and 406 fixed bytes per copy.
Their downstream bindings and unwind are outside this auxiliary check.
The larger shape's original probe emits 262 and 989 bytes against
841 and 1005. The latter at 0x393dd50 already has a distinct rust-core
comparison. Its binding to the current model remains open.

## Deque cleanup

[row.rs](row.rs) isolates the 72-byte row. The 8-byte leading key
space, buffer at +8, nested collection at +32 and final word preserve
the destruction offsets. The key space can include padding. The row
and inner iterator addresses are exposed alongside deque and slice
drops. Four CGUs and LLVM inline threshold 250 produce the following
complete functions. These are probe settings. Two CGUs give a
918-byte combined drop and no 841-byte body.

| ELF VA | Role | Raw | Fixed | Equal-size FDEs | Matches |
|---|---|---:|---:|---:|---:|
| 0x458ea60 | VecDeque::drop | 789/841 | 789/789 | 31 | 1 |
| 0x4532b50 | Dropper cleanup | 332/356 | 332/332 | 65 | 1 |
| 0x452d280 | row drop | 191/203 | 191/191 | 205 | 4 |
| 0x39077c0 | dying_next | 906/938 | 906/906 | 243 | 3 |

The deque relocation at +0x331 names Dropper and reaches 0x4532b50.
The slice drop has identical object bytes. Count one target. The row
and iterator symbols reached through both cleanup paths agree. All
four row copies use 0x39077c0. The three iterator copies use different
Location addresses. The selected iterator's two PC32 references match
the object path and line/column at navigate.rs lines 600 and 198.
GOT slots 0x64df4c0 and 0x64df830 resolve to 0x1680cab and 0x1680c10.
These checks use the same field, mutation and frame rules as the
receivers. The four row and three iterator matches keep their earlier
registrations. Only the deque and guard are added beside the three
receivers. There is no first-party credit. The
[map drop review](../RE-001-node115-map-drop-owners/README.md) traces
Foundation calls into this chain. The 0x44e2170 cleanup, outer iterator
model, data placement and final link remain open.

Main registered 0x4532b50 first (RE-001-i3929-slice-byte-map40), so this packet
keeps its comparison of that body but registers only the other four extents.

## Reproduce

Linux x86-64, Bash, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
Rust 1.95.0, locked offline archive-value-ownership dependencies.
Run from the repository root, assertions enabled.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-perp-meta-copies
w=$(mktemp -d work/meta.XXXXXX)
for i in a b; do
    bash research/work-items/RE-001-node115-leaf-receivers/build.sh "$w/lib-$i" "$w/drop-$i"
    bash "$p/build.sh" "$w/lib-$i" "$w/out-$i"
    python3 -B "$p/check.py" "$w/out-$i" | diff -u "$p/offline.log" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation adds --write to check.py and --register to register.py
before make catalogue. The existing register_census_delta routine checks
overlaps before three new rows move to dep-rust-core-02 and one to dep-rust-alloc-02.
