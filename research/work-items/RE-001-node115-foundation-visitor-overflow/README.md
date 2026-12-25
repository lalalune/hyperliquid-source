# RE-001 #3906 · Which additions can overflow in the foundation visitors?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 4a907e6ae1. Static comparison only. All coordinates are ELF VAs.
The [foundation data survey](../RE-001-node115-foundation-data-closure/refs.tsv)
left two panic Locations open. Can compiled map and sequence visitors
distinguish the two checks and reproduce the data behind their operands?

## Evidence

Scanning all 422 FDEs starting in [0x372eed0,0x377cfe0) gives 85 references
to the following two 24-byte records. Each is a RIP-relative LEA into RDI
followed by a call through 0x64df520. Its RELATIVE relocation points to
[0x1681da0,0x1681db9). All 25 bytes of that registered helper compare raw
equal. The compiled callers name panic_const_add_overflow. The symbol at
the registered body is core::num::overflow_panic::add.

| Location | RELATIVE path | Length | Line | Column | Sites |
|---|---|---:|---:|---:|---:|
| 0x647dd08 | 0x4365e0 | 60 | 570 | 9 | 49 |
| 0x6473f88 | 0x4366e1 | 64 | 1096 | 17 | 36 |

At 0x37315d0 the comparison with 0x3a (colon) precedes the zero test
at 0x37315da. JE at 0x37315dd reaches 0x3731713. The path that continues
stores RAX at +0x28 and reads the value. All 49 JSON examples have this
colon check, JNE, TEST RAX,RAX and JE pattern. The compiled Location
points at the index increment in serde_json SliceRead::discard.

For example, at 0x376751e the visitor increments RBP. After an iterator
end check it tests RBP at 0x376752a and jumps on zero to 0x3767720.
35 sequence visitors have this increment and test pattern. In the
remaining visitor at 0x376bb90, the compare at 0x376bca1 tests R14
against -1 and JE reaches 0x376be9b. The unsigned boundary for adding
one is the same. The sequence Location names the count increment in
serde_core SeqDeserializer::next_element_seed. Whether either overflow
can occur with real inputs is unknown.

## Implementation and comparison

[offline.log](offline.log) gives every half-open FDE, predicate and branch
bytes, LEA and call bytes, raw and outside-field counts and source digest.
The replay verifies the registered compiled bytes for 85 FDEs (61 distinct
source hashes), 58,010/62,668 raw and 57,456/57,456 outside 1,303 four-byte
fields. In 83 callers the two operands are PC32 and GOTPCREL. The registered
sources for 0x375d4b0 and 0x37604c0 already contain placed operands.
All 13 bytes of those instruction pairs agree directly.

Two fresh builds reuse the licensed [user rows](../RE-001-node115-foundation-json-user-quantities/)
and [vote tracker](../RE-008-alt-vote-trackers/) Rust models. The ten starts
on the build lines have nine distinct body hashes, 7,231/7,825 raw and
7,193/7,193 outside 158 object fields. Each must match its registered body
and relocation offsets, types and addends. The two JSON instances have
different symbols and identical object bytes. For sequence layout twins
the checker requires one unambiguous Location and path across matching
candidates. These counts are a subset of the 85. No new windows or gate
changes.

The checker follows each compiled PC32 operand across codegen units,
then the Location's R_X86_64_64 pointer into the path. The target pointer
is resolved separately via RELATIVE. It compares all 24 file bytes and
the complete path bytes. The compiler prefix remap uses the observed
vendor root explicitly, so path spelling is a build input. Length, line,
column and the selection of these records by the callers are checked
without adjustment. No vendor source or line directives were changed.

With the same consumer and path remap, vendored serde_json 1.0.152
reproduces line 570. Version 1.0.154 gives line 597 despite identical
caller text and column. This distinguishes source layouts, without
identifying an exact upstream version. The two JSON rlibs are built
directly with rustc using the locked dependencies of the existing
EVM user rows probe and the x86-64 fast_arithmetic setting. The
sequence build uses its own locked serde_core 1.0.229.

## Independent consumer check

The [block hash reader](../RE-001-node115-foundation-block-hash-reader/)
previously missed line 570. From the 0x3752ce0 lane visitor the call at
0x3752e4d reaches 0x3d411c0, which calls 0x3d44b70 at 0x3d412f5.
Both versions compile the same two bodies (1,845/2,016 raw, 1,820/1,820
outside 49 fields). These helper bytes are separate from the 85 visitors.
The checker follows all five Location operands in the outer object.
At operand 0x3d417ab, 1.0.152 reproduces the distinct record at
0x6479d30 and its read.rs path. Version 1.0.154 again gives 597 instead
of 570. The other four operands point in pairs to 0x6479da8 and
0x6479dc0. Both versions agree with those de.rs records at line 1434
column 17 and line 1445 column 17 including the remapped 58-byte path.
These comparisons reuse the reader's separate locked alloy dependencies
and two consumer codegen units. No previous negative result is changed.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0, LLVM
22.1.2, Python 3.12, Capstone 5.0.7, pyelftools 0.33 and the vote tracker lock
dependencies cached locally. Release ThinLTO, checked overflow, v0
symbols. Use fresh relative directories. No captured or probe executable
is run.

```sh
p=research/work-items/RE-001-node115-foundation-visitor-overflow
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do bash "$p/build.sh" "work/overflow91$i"; done
python3 -B "$p/verify.py" work/overflow91{a,b} >work/recheck91.log
cmp "$p/offline.log" work/recheck91.log
```

Controls reject shifting the start, inverting JE, redirecting either
operand by one bit, truncating a record, changing its line, corrupting
the path or shifting the path pointer. A masked operand alone cannot
distinguish a redirect. The checked binding does. The other 75 callers
use stored comparison inputs. Unwind identity, other helpers, layout
names, references outside the lane and whole-ELF identity remain open.
Next test whether the same version distinction survives in the
parse_str helper reached through slot 0x64e08f8.
