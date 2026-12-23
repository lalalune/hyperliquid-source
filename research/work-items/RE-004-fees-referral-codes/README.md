# RE-004 #3913 · How does code_to_referrer write a ring or tree?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree a503d6098f. One vendored rmp-serde comparison allocated
to fees. No first-party or acceptance change.

## Evidence

ELF virtual addresses with exclusive ends. The decoded E8 caller
scan finds 0x3c13960 alone. At 0x3c145df it loads 16 bytes at
0x450f00 (`code_to_referrer`). After calling 0x41c6110 it selects
r15+0x8f0. One path sets up a tree iterator from root, height
and length. The other calls 0x4561d20 and sets tag 2. Both pass
rsp+8 at 0x3c14698 to the FDE 0x413d530..0x413dad5, index 73504
in .eh_frame_hdr. census.json contains the caller setup, FDE,
object and target bytes, references and two-build comparison.

At +0x1a the writer tests a dword for 2. On equality it adds
two span lengths, each computed from a pointer difference divided
by 48. Otherwise it uses the count at +64. Counts above u32::MAX
use a 128-byte buffer. The ring loop exchanges spans at 0x413d6c7
and advances by 48 at 0x413d6f9. It passes the entry base and
base+24 to the element writers. The tree path calls 0x37ca8e0.
For a borrowed writer the elements reach 0x41d35d0 and 0x41cf6c0,
then 0x41d3f60 ends the pair. Buffered equivalents are 0x41d31e0,
0x41ce910 and 0x41d4150. The second element shares the hex formatter
GOT slot 0x64e4d08 with the user_states keys.

## Implementation and comparison

code.rs uses an L1Map of String to a 20-byte newtype. This model
reproduces both element writers and the collection. The exact domain
types and constraints on valid codes remain unknown. A reverse-order
tuple slice is a second serialization use to retain shared element
helpers. The build adds inline hints to both iterator size_hint
methods in a scratch copy of the repository L1Map source. Without
these hints the compiled body has the correct length but starts
testing the tag with 48 83 3a 02 at +0x1a. The target uses 83 3a 02.
After binding each build's own fields the control still differs in
269 positions through +0x14e. The optimizer settings are experimental.

Two builds agree on all 301 instructions of the root after placement.
1369/1445 bytes agree raw, including all 1361 outside compiler fields.
The replay checks the decoded references and applies S − P − 4 to
12 PLT32, eight GOTPCREL and one PC32 fields. It checks the overflow
Location at 0x6481ff8 (encode.rs line 525 column 17), path relocation,
CIE and personality slot, CFI, FDE pointers and 60-byte LSDA. Only
one equal-sized FDE agrees outside the same fields. Shifting the
interval either way by one, moving any destination by one and all
11560 one-bit mutations fail equality.

Seven of ten direct internal helpers match after placement (2509/2643
raw). The tree next method is 507 versus 539 bytes. Tuple ends are
504 versus 489 and 346 versus 324. No helper registration. Indirect
callers, transitive code, data, vtables, runtime resolution and whole
component identity remain open. Next compare referrer_states at
0x414f2d0 with the same iterator and a 104-byte stride.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU nm 2.42, rustc 1.95.0 and LLVM 22.1.2. Reuse
the locked offline dependencies and scratch rmp-serde 1.3.0 build
with the UnknownLengthCompound::from inline hint. build.sh records
-O with overflow checks, ThinLTO, 16 CGUs and LLVM thresholds 200,
120 and 150. Only independent Rust tests execute. The two tests
check layout, both collection arms, a split ring and 0..16 entries
across the MessagePack fixarray boundary. Large-count evidence is
static. No captured executable runs.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-referral-codes
bash research/work-items/RE-004-fees-row-hex/build.sh
bash research/work-items/RE-004-fees-users-seq/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial registration run `python3 -B "$p/census.py" --write`,
`python3 -B "$p/register.py"` and `make catalogue`. This window
uses the dep-vendored-crates-06 shard beside the other fees writers.

Registry note 2026-12-22: another lane registers the same interval as
node115-fp-fees-referral-sequence-413d530. This packet stays as an
independent rebuild and registers no window.
