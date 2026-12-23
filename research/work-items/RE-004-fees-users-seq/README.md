# RE-004 #3913 · How does the fees user_states field write its sequence?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 00fe92bccb. One vendored rmp-serde comparison allocated
to fees. No first-party byte credit or acceptance change.

## Evidence

The coordinates are ELF virtual addresses with exclusive ends. The direct
E8 caller scan and instruction replay find one caller per root. The
[earlier row packet](../RE-004-fees-row-hex/) traces both outer writers.
Each loads the eleven-byte key `user_states` and takes the following field
address from r15. See the setup bytes, .eh_frame_hdr indices, FDE records
and complete original and compiled bodies in census.json.

| Outer writer | Key load | Field | Call | Complete FDE | Raw equal | Selection |
|---|---|---|---|---|---:|---|
| 0x28b7cf0 | 0x28b7de6 | +0xb0 | 0x28b7e11 | 0x220fe90..0x22107a4 | 2194/2324 | selected |
| 0x3c13960 | 0x3c144c5 | +0x888 | 0x3c144f2 | 0x4196d10..0x4197624 | 2182/2324 | excluded |

In both bodies +0x17 and +0x1b load a pointer and count at input +8
and +16. The high 32 count bits select the buffering path at +0x55,
which requests 128 bytes. Otherwise +0x33 calls write_array_len.
The iterator advances by 256 at +0x143 and +0x685. At +0x153 the
key address is base +232. The owned and borrowed row calls at +0x470
and +0x59d use the bucket base. A model with an IndexMap of 20-byte
keys and 224-byte values gives those offsets, including eight bytes
between row and key. The equality branches inspect maps at +128 and
+160. The overflow location referenced at +0x83c identifies
rmp-serde/src/encode.rs line 525 column 17, the buffered element
increment. These observations support the modeled collection and
writer choices. The original types and economic field meanings remain
inferences.

## Implementation and comparison

collection.rs reuses the independently written row with fixed-width
hexadecimal addresses. A second borrowed-key tuple caller retains the
two key writers. The plain vendored rmp-serde build produces 2294 bytes
and loads configuration before allocation. In a scratch copy only, the
build adds an inline(always) attribute to UnknownLengthCompound::from
on the existing line and remaps the source path to the one observed
through both target Location records. This is an experimental build
choice. The source provenance of the original optimizer settings is
unknown. No instructions or object bytes are edited.

Two builds agree on each complete post-ThinLTO STT_FUNC and its
relocations. In each target all 2172 bytes outside the 38 four-byte
fields agree. The verifier binds 23 PLT32, 14 GOTPCREL and one PC32
field to the decoded calls, slots and Location, then evaluates S − P − 4.
It checks all 2324 placed bytes, the 24-byte Location with its path
relocation, 61 path bytes, CFI following the FDE augmentation and the
156-byte exception table. Shifting either boundary window by one,
moving any destination by one or flipping any single target bit fails
equality. The plain build is retained at its actual length. Eight Rust
tests include the 0..16 sequence lengths across the fixarray transition,
tuple and key encoding, row layouts and every subset of row fields.

The equal-length FDE search at these field offsets finds just the
two roots. They use different copies of the helpers. Of 16 internal
direct destinations per root, eight placed helper bodies agree for
0x220fe90 and six for 0x4196d10. The two short map destructors account
for that difference and favor the first representative. Four row
writers still differ at Boolean guards. The other 14 helper comparisons
have unequal extents. offline.log lists every size and residual.
No twin or helper is registered here. Indirect callers, transitive
placements, vtables, runtime bindings, CIE and personality placement
and whole-component identity remain open. Next isolate why the
borrowed tuple end is 504 bytes versus 489 at 0x22997f0.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU nm 2.42, rustc 1.95.0 and LLVM
22.1.2. The row build supplies the source and two locked sets of
dependencies. IndexMap 2.7.1 comes from the locked duplicate-key
visitor workspace. build.sh specifies the full arguments including
opt-level 3, overflow checks, ThinLTO, 16 CGUs and inline threshold
250. Only independent Rust tests execute. Static target reads only.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-users-seq
bash research/work-items/RE-004-fees-row-hex/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate use `python3 -B "$p/census.py" --write`, then
`python3 -B "$p/register.py"` and `make catalogue`. The dependency
entry goes into dep-vendored-crates-06 beside the fee array writers.
