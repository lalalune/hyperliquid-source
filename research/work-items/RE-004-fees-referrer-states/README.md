# RE-004 #3913 · How does referrer_states write its 104-byte entries?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 4d8668991c. One vendored rmp-serde sequence. No row,
helper, first-party or gate credit.

## Evidence

ELF virtual addresses, exclusive end. census.json preserves the complete
object and target bytes, FDE and caller setup. The decoded E8 scan
finds only 0x3c13960. At 0x3c1450c it loads the 15 bytes referrer_states
from 0x7b9cba. The value at r15+0x8d0 supplies a tree or ring iterator.
The ring path calls 0x4561cb0 and sets tag 2. At 0x3c145c5 the writer
passes rsp+8 to 0x414f2d0..0x414fbaf, index 73561 in .eh_frame_hdr.

The first dword selects two span lengths divided by 104 for tag 2
or a count at +64 otherwise. The high half of this count determines
whether to call 0x3d50270 at +0xa8 or allocate 128 bytes at +0xde.
The ring advances by 104 at +0x1f6 with value at +24. The tree path
calls 0x37c4200. The first elements reach 0x41cf6c0 or 0x41ce910,
the same hex key helpers used by the other state collection. The
second elements reach 0x3c1f7c0 at +0x4f4 and 0x3c1fd80 at +0x5f1.
Both point to the corresponding nested map sequence in the s field.
The [time writers](../RE-004-fees-time-writers/) trace the borrowed
row to 0x4191f60 and the nested timestamp.

## Implementation and comparison

The [referrer row model](../RE-004-fees-referrer-row/) supplies the
80-byte value in an L1Map with a 20-byte key. The 72-byte iterator
and two size_hint inline hints follow the [code_to_referrer
comparison](../RE-004-fees-referral-codes/). A second tuple use keeps
the key helpers shared. These are model and build choices. Static
agreement does not establish the historical Rust types, business
meaning, or handling of all possible inputs.

Two builds agree on the full 464-instruction root. 2148/2271 bytes
agree raw and all 2139 outside compiler references agree. The verifier
checks the decoded destinations of 20 PLT32, twelve GOTPCREL and one
PC32 references and applies S − P − 4. All 2271 bytes then agree.
The overflow Location at 0x6481ff8 names encode.rs line 525 column 17.
CFI, CIE, personality slot, FDE pointers and 132 LSDA bytes agree after
resolving references. One equal-size FDE matches outside those fields.
Both one-byte shifts, 33 wrong destinations and all 18168 one-bit
mutations fail equality. Without the two inline hints the body still
measures 2271 bytes. A qword tag test at +0x1a starts a run of 296
differences through +0x174 after placement.

Of 15 internal direct functions six agree after placement. Seven have
different sizes. Both row calls have same-length candidates with two
different bytes each. At offsets 444 and 424 respectively the object
compares the named-field flag to 1 and branches on inequality. The
target compares to 0 and branches on equality. The branches agree for
0 and 1 only, verified across all 256 inputs. Both comparisons remain
negative and no duplicate of the earlier rows is registered.
Indirect callers, transitive helper and data placement, vtables,
runtime resolution and full-component identity remain open. Next
check whether sharing the nested L1Map serializer changes those guards.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU nm
2.42, rustc 1.95.0 and LLVM 22.1.2. The first two scripts provide
locked offline dependencies and scratch rmp-serde 1.3.0 with the
UnknownLengthCompound::from inline hint. build.sh specifies -O with
overflow checks, ThinLTO, 16 CGUs and LLVM thresholds 200, 120 and
150. Only independent Rust tests run. They check ring offsets and
0..16 entries across the fixarray transition in both representations,
including zero and nonzero n. Large counts are checked statically.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-referrer-states
bash research/work-items/RE-004-fees-row-hex/build.sh
bash research/work-items/RE-004-fees-users-seq/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial registration run `python3 -B "$p/census.py" --write`,
`python3 -B "$p/register.py"` and `make catalogue`. The dependency
shard is dep-vendored-crates-06.
