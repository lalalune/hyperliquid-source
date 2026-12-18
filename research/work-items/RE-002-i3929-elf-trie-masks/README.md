# RE-002 #3929 · Which prefix masks and tracing tables do the trie retainers use?

RR04 ELF integration, vendored-crates and Rust core. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 4244b3d790 on f92be44fba. Static observations and
dependency comparisons. All addresses are ELF virtual addresses, ends exclusive.

## Evidence

The sole RELATIVE addend naming 0x93ee98 is at GOT slot 0x64df7a8.
The [audit](../RE-002-node115-data-objects/) has zero bytes compared
for this 2,080-byte object. The only full occurrence in the file agrees
with the compiled nybbles 0.4.8 SLICE_MASKS static. Row n, from 0 through
64, is a little-endian 256-bit integer whose high 4n bits are set.
The row for 64 ends at 0x93f6b8. For example, 0x1455b97 loads a length,
0x1455b9a multiplies it by 32 and 0x1455b9e adds the GOT contents.
The four ANDs at 0x1455be2..0x1455bf1 consume a whole row. At 0x1455cab
the pointer is loaded separately and 0x1455cc5 and 0x1455ccb load
two halves. Those FDEs match is_prefix_added and get_removed_mask.

Scanning all possible final signed disp32 fields in .text and decoding
each containing FDE from its start yields 58 MOV/ADD references in 19
FDEs. This does not exhaust arbitrary computed addresses or instructions
with trailing immediates. Thirteen complete bodies reproduce 19 of the
operands at the same offsets with GOTPCREL relocations to that symbol.
They comprise the two helpers above, two maybe_track_nontarget bodies
and three groups of retain_leaf_proof, retain_branch_proof and
retain_extension_proof. The leaf +301 fields select 0x14343a0, 0x1448a30
and 0x5bd62b0 respectively. The first two have interchangeable masked
bodies. The third measures 240 bytes against 218 in this build.

| Branch and extension | Message addresses | Value table for path | Debug method for path |
|---|---|---|---|
| 0x1433c40 and 0x1434480 | 0x458ba3 and 0x458bcd | 0x63f4db0 | 0x1435940 |
| 0x14482d0 and 0x1448b10 | 0x45a4c4 and 0x45a4ee | 0x63f5af8 | 0x144d280 |
| 0x5bd5b50 and 0x5bd63a0 | 0x940d49 and 0x940d73 | 0x64beb20 | 0x5bd6cd0 |
| 0x430d990 +0x468b and +0x33af | 0x7ca4b1 and 0x7ca4db | 0x6485470 | 0x4350cb0 |

The fourth row is an inference from two instruction groups inside a
25,942-byte FDE. Their callsite loads select 0x64efa48 and 0x64efa60
through 0x64df998 and 0x64df9b8. Their message bytes and ordered LEA
targets agree with the three aligned groups. The [metadata](../RE-002-i3929-elf-tracing-metadata/)
and [registration paths](../RE-002-i3929-elf-tracing-paths/) already
identify those sites. The [erased table study](../RE-001-i11362-w11n17-erased-table-bindings/)
independently observed the third path chain. The [trie census](../RE-002-i3929-alloy-trie-census/)
already compares the six branch and extension bodies.

Each group has four Value tables. Branch uses all four and extension
uses three. Following +24 reaches a 23-byte record method. Its +10
operand supplies a Debug table whose +24 slot selects the formatter.
The 16 chains converge on 13 record methods and 13 Debug tables.
Four use the shared Arguments record at 0x5d00090. Twelve wrappers
listed as different referents of that body in exact-copies-differing-callees
now have compiled DebugValue candidates backed by the producer, both
vtable layouts and both relative relocations. Swapping 0x1439b80 and
0x1439a60 would preserve both the outer table bytes and the wrapper
shape. The inner tables 0x63f5230 and 0x63f5110 select different
54-byte binary-mask and 53-byte boolean formatters. All four path
formatters in the table above remain unequal at 322/322/322/328 bytes
against an 8-byte forwarder. The other twelve chains match through
the formatter body. The indirect visitor implementation is open.

## Implementation and comparison

[offline.log](offline.log) records target and compiled hashes, FDE
bounds, unlinked section indices, raw fields, addends, symbols, RIP
destinations and GOT addends. Of 45 distinct data records, 3,570 bytes
match raw, including zero relocation storage. The checker verifies
offsets and follows 29 vtable and six Location pointers separately.
The audit had 288 bytes compared. Its remaining 3,282 here comprise
2,080 mask bytes, 512 Value bytes, 128 Debug bytes, 348 message bytes,
144 Location bytes and one 70-byte path. The four unequal path methods
leave 32 bytes of method pointer storage without matching code behind
them. The source path is explicitly remapped from the observed prefix.
Neither that prefix nor the audit delta represents new registry credit.

35 distinct FDEs across ten unlinked hashes agree outside 270 four-byte
fields (161 GOTPCREL, 30 PLT32 and 79 PC32). Raw equality is
12,740/13,737 bytes, with zero completely raw bodies. Outside fields
12,657/12,657 bytes agree. Parsed unwind records agree apart from four
extra zero CFA padding bytes in the target at 0x1439ba0. Controls reject
a shifted data object, a flipped mask bit, the adjacent GOT slot, a
truncated or mutated body per match and the wrong helper twin.
Ten full-extent negatives include the four formatters, two tracking
candidates and four update candidates. These comparisons do not prove
a unique crate version, the inlining hypothesis, the implementations
behind all imported/allocator/dispatch edges, or final linked identity.
No registry or gate changes. Next compare the Nibbles path shifts at
lengths 0, 32, 33 and 64 and follow their hexadecimal helper.

## Reproduce

Linux x86-64, Python 3.12.3, NumPy 2.3.5, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0 (59807616e). Use the repository root and cached
Cargo registry with alloy-trie 0.9.5. The existing census harness lock
SHA-256 is 3d692d0a4545cc542eeb3442a4cc92c27c5f4ff9cb8ded56ffa08fa4c9eef89b.
Release ThinLTO with overflow checks, saved objects and the one path
remap in build.sh. No executable is run. Both clean builds produced
log SHA-256 1e7e493a2e3cdd85d6dfb290bdfc933ab457a42c3ce43ca8ac15222d01616c4d.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-trie-masks
for d in A B; do
    bash "$p/build.sh" "work/i21trie$d"
    python3 -B "$p/check.py" "work/i21trie$d" >"work/i21trie$d.log"
    cmp "$p/offline.log" "work/i21trie$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
