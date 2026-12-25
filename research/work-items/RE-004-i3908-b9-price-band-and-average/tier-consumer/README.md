# RE-004 #3908 · Can default leverage consume the actual tier model?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3baf1f4f7b177eafbeb6e7bfc8db4a906dc6af34. ELF VAs, ends exclusive.

## Reproduce

Run `bash research/work-items/RE-004-i3908-b9-price-band-and-average/tier-consumer/build.sh`
from repository root. The locked b9 offline ThinLTO harness and two
independent target directories use the table-chain flags. See result.log
for source hashes, tool versions, object hashes, disassembly, tests,
RELA records and complete comparison bytes. Only synthetic Rust tests
execute. No captured code runs.

## Evidence and implementation

The previous state-search-chain modeled leverage as a u32 truncated
to u8 and constructed a substitute deque. In a scratch copy, build.sh
now imports the MIT RE-007-risk-tier-115 initializer and its original
RE-007-risk-builtin-tier-aligned Value. Retain the harness allocator,
adjust module visibility and paths, and add first.rs to read the same
Table directly. Restore the resolver's unwrap line 247 after removing
the substitute initializer. The initial unpadded trial emitted line
233 and failed the location comparison.

The #115 initializer starts the loop at 1 (0x38dfbe6) and stores a
byte from r15b at 0x38dfc66. The Rust model places NonZeroU8 at
value offset 24. The resolver compares the ID with 50 at 0x3c4315d.
The reader loads a dword at 0x420aee1, compares AL with 20, selects
with CMOVB and zero extends CL. Rust leverage.get().min(20) emits
the same sequence with no u32 field or explicit truncation. Thus
the dword load alone does not establish a four-byte field. The
original source type and validity of zero in arbitrary custom data
remain unresolved.

## Results and limitations

The five existing FDEs at 0x42051d0, 0x420adb0, 0x3c43150, 0x4556c50
and 0x455cb20 retain 1,742/1,806 raw and 1,806/1,806 placed bytes
using S+A-P with no masks. Two raw and three placed matches. Reject
1,806 single-byte mutations, 17 displacement changes and both search
swaps. All four resolver references name the same 8,200-byte static
in another object. File bytes match before relocation. Its slot zero
points to a 1,367-byte initializer versus 1,450 target bytes. The
separate risk placement agrees with the target, but this joint build
does not reproduce that function. No initializer credit or new extent.

Three Rust tests include the two original storage tests. The joined
test shadows each built-in with a custom row and checks pointer choice,
then forces custom selection for keys 50 through 304 carrying 1..255.
Both deque and tree have a second row with leverage 1. Compare all
610 outputs against the decoded fallback, ID boundary and clamp.
Reject one mutation per output. The empty built-in returns 3. No
custom zero leverage is constructed. This is static target analysis
plus offline source behavior, with no component gate change. Next
isolate the joint initializer's codegen difference from the separate
four-codegen-unit risk build and recheck the same five callers.
