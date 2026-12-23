# RE-004 #3913 · Which serializer writes FeeTracker user_states at 0x528ece0?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree f1da0ebfaf. One vendored rmp-serde window allocated to
fees. No helper credit, first-party count change or gate change.

## Evidence

All addresses are ELF VAs with exclusive ends. The decoded direct E8
caller scan finds 0x56795d0 alone. At 0x56799b2 it loads the eleven
bytes at 0x9290e5 (`user_states`), calls 0x57cf860 and passes r15+0xb0
in rdx at 0x56799dd. The .eh_frame_hdr entry 103065 and FDE at
20163452 decimal cover 0x528ece0..0x528f67f. census.json retains the
setup bytes, both full bodies, unwind bytes, fields and referents.

The 477 instructions include a count load at +0x20 and high-half
test at +0x27. Counts through u32::MAX take the array header call
at +0x38. Larger counts take the 128-byte allocation at +0x67.
The iterator advances 256 bytes per bucket and takes the key at
+232. Instructions at 0x528eea1 and 0x528ef39 write 0x92. Unlike
the shorter [sequence writers](../RE-004-fees-users-seq/), this
body includes both tuple header stores and the extra growth call
to 0x5963650 at +0x726. The two key helpers 0x531fe80 and 0x5320910
pass length 20 through the same GOT slot 0x64e4d08. The row calls
at +0x46e and +0x59b reach 0x5498990 and 0x54990e0.

## Implementation and comparison

A newtype over a fixed-width hex key and the derived Address field
from the [row reconstruction](../RE-004-fees-user-row/) reproduce
the key and row helpers in one build. The key newtype lets the
bytes-only probe reject the newtype before formatting. IndexMap
2.7.1 with a 224-byte value gives the observed key offset and stride.
These are inferred representations. No economic interpretation or
exact original type names follow from the comparisons.

Two post-ThinLTO builds agree. 2323/2463 bytes match raw, including
all 2307 bytes outside compiler fields. Resolve 24 PLT32, 14 GOTPCREL
and one PC32 references using the symbol roles, decoded instructions
and dynamic records, then apply S − P − 4. All bytes agree. The PC32
operand identifies a 24-byte Location at 0x64a46c8 and the same 61-byte
encode.rs path at line 525 column 17. The verifier checks CFI, CIE,
personality slot, FDE and LSDA pointers and the 152-byte exception
table. The search over equal-sized FDEs with these field offsets
finds one shape. Both one-byte shifts, all 39 destination changes
and every single-bit change fail equality.

Raising the cold inlining threshold from 45 to 120 yields 2492 bytes
including an inlined growth path calling realloc. Dropping the previous
packet's inline hint on UnknownLengthCompound::from gives 2479 bytes.
Neither control is aligned or credited. Both use the original lengths.
The eight Rust tests cover 0..16 entries across the fixarray boundary,
key text, stride, row offsets and field subsets. The large count path
is checked statically only.

Ten of 17 direct internal helper bodies agree after placement
(4780/5113 raw). Seven have unequal lengths in this build, including
the borrowed header, two equality helpers, two unsigned encoders and
both tuple ends. See offline.log for every size. The two rows already
have registrations. No helper is added. Tail and indirect callers,
transitive data, vtables, runtime bindings and whole-component identity
remain open. Next compare the 48-byte iterator root 0x413d530.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, GNU nm 2.42, rustc 1.95.0 and LLVM 22.1.2.
The first two scripts provide the locked offline dependencies and
scratch rmp-serde builds. build.sh records the full probe options
including -O, overflow checks, ThinLTO, 16 CGUs, import limit 105,
inline threshold 250 and cold threshold 45. Only the independently
built tests execute. The captured node is read statically.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-users-map
bash research/work-items/RE-004-fees-row-hex/build.sh
bash research/work-items/RE-004-fees-users-seq/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial registration use `python3 -B "$p/census.py" --write`,
`python3 -B "$p/register.py"` and `make catalogue`. The dependency
shard is dep-vendored-crates-06.
