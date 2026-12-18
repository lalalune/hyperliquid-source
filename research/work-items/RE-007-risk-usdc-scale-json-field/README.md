# RE-007 #3916 · Clearinghouse JSON sequence field 14 at 0x1d6e660

Risk research allocation, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference b41ede7bfd. The [JSON access census](../RE-001-node115-vendored-p05-json-access/)
left this function unreproduced. What does the eight-byte result represent?

## Observations

The FDE covers ELF VA [0x1d6e660,0x1d6e6d4), file offsets
[0x1d6d660,0x1d6d6d4). In the parent [0x1f5e410,0x1f62ecc) the call
at 0x1f62436 supplies a result slot at stack +0x1a0. The branch at
0x1f62447 checks for error tag 2. On the other path, a tag different
from 1 at 0x1f624e0 jumps to 0x1f629d7. There the descriptor at
0x6422198 names `struct Clearinghouse with 19 elements` and EDI is 14
before 0x2cf1300. The existing field matcher binds zero-based index 14
to `usdc_ntl_scale`. On success two MOVSD instructions move the qword
from stack +0x1a8 to +0xc8.

The reader calls 0x1dbe700 at +16. A returned error forwards the pointer
at +8 with tag 2. False availability writes tag 0. True availability calls
0x1f9daa0 at +64, forwarding its error to the same tag-2 block. Success
copies the qword at +8 and writes tag 1. The callee references descriptor
0x6421dc8 twice. Its text is `tuple struct UsdcNtlScaleSerde with 2 elements`.
Both inner missing indices 0 and 1 reach the same length helper as the
parent. This establishes a two-element wire reader behind the one-qword
projection. The omitted second value has no load in this function.

## Comparison

[lib.rs](lib.rs) projects the first field of a derived pair. The independent
[sequence visitor](root.rs) calls a non-inlined generic wrapper around
`SeqAccess::next_element`. This isolates the outer call without forcing
the inner f64 and usize readers out of line. The surrounding Holder, Outer
and Next types only drive code generation. The build extends the locked
[RE-002 reader](../RE-002-node115-elf-json-struct-readers/) in a temporary
directory and uses StrRead with unmodified vendored dependencies. The
Token name comes from the MessagePack work. The caller alone cannot
distinguish transparent integer wrappers of equal layout.

The tuple's first read at 0x1f9db7f calls the linked deserialize_f64
at 0x1e24050. The second at 0x1f9dc16 calls 0x1d77620. Its three
Expected references select 0x6435570 and 0x6420000. Both tables
point at +24 to 0x26a1c00, which formats the five bytes `usize` at
0x94518f. The other 389-byte reader at 0x1d772e0 selects 0x26a1720,
which formats `u64` at 0x94518c. This distinguishes their diagnostics
despite equal integer width. The probe uses usize for the JSON field.
The earlier MessagePack layout probe used u64. The JSON evidence
does not establish the original type declaration or validation policy.

The verifier compares those two selected inner calls and the tuple's
peek_error and end_seq calls to four existing RE-002 linked bodies.
The unsigned reader attribution follows the [number visitor
comparison](../RE-002-node115-json-number-visitors-link/).

Two independent builds agree on the three machine-code bodies, symbol
bindings, relocation lists, exception tables and decoded CFI rows.
The only newly registered dependency window is the first row.

| ELF VA | bytes | raw equal | outside relocations | fields | CFI rows |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x1d6e660 | 116 | 111 | 108/108 | 2 | 15 |
| 0x1dbe700 | 303 | 291 | 291/291 | 3 | 9 |
| 0x1f9daa0 | 728 | 615 | 612/612 | 29 | 14 |

The two PLT32 fields at +17 and +65 have width four and addend -4.
Their symbols must be the two helper definitions from this build.
The helper comparison checks all 32 four-byte PC-relative fields against
their object relocations and target destinations, including four GOT
slots resolved via RELATIVE addends. The tuple's 64 LSDA bytes at
0x1e23d8 agree exactly. The two other FDEs have no LSDA. The earlier
linked lookahead and the previous tuple comparison are checked separately.

The [baseline](baseline/) retained a temporary inline(never) edit on
next_element_seed in a SliceRead build. This reproduced the length but
only 105/108 unmasked bytes. It also shortened the tuple to 637 bytes.
The old build tests a byte against zero and branches on inequality.
At +69 the node and the new build test a dword against one and branch on
equality. Those branches agree on tags zero and one and may disagree
on other bit patterns. The verifier rejects the baseline at +69, +72,
+73, twelve outer mutations and 34 helper mutations including every
relocated operand. No extra mask is applied to tag or branch bytes.

Open gaps include original type names, the production inlining context,
transitive helper identity, object-side anonymous data and vtable contents,
raw CFI encoding, other map branches, runtime semantics and whole-ELF placement.
No gate change. Next identify the decoder and missing-field policy of the
following field at index 15.

## Map and sequence paths

[map.py](map.py) rechecks the existing 908-byte field visitor at 0x2747080
and the dispatch in the same parent. The signed table at 0x5d1a90 sends
index 14 to 0x1f5e759. A changed displacement is rejected. The qword at
stack +0x188 starts at zero. A nonzero value branches to 0x1f60eda
before consuming another colon or value. The first occurrence checks
for a colon and calls the same tuple reader at 0x1f5ef29. On success the
load at 0x1f5ef3c takes only the first qword of the payload, stores it at
+0x728 and sets the flag to one. Final assembly copies that qword to
+0xc98. The missing path at 0x1f60dc7 tests the same flag. Both error
blocks name the 14-byte key at 0x5d43af. The format strings distinguish
duplicate from missing. See [map.log](map.log) for bytes, branches and
calls. No parent or key visitor registration.

On the successful sequence path, 0x1f628e7 copies the qword from +0xc8
to +0xc98, the same destination as the map load and store at 0x1f6219e.
The 0x510-byte result starts at +0x7b8. The sequence path takes its
0x500-byte tail directly from +0x7c8, while the map path first copies
the result through +0xeb8 to +0x1a0 and takes the tail from +0x1b0.
Both tails go through +0x16a8 to the saved return pointer plus 16 at
0x1f6054d. The first two qwords are written separately. These copies
resolve through GLOB_DAT slot 0x64df508 (memcpy). Both routes yield
result offset 0x4e0, independently agreeing with the field matcher.
These are static success edges. No assumption is made about libc's
implementation or other result variants.

## Reproduce

Use Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0 from repository root.

```sh
p=research/work-items/RE-007-risk-usdc-scale-json-field
python3 -B "$p/verify.py"
python3 -B "$p/baseline/verify.py"
python3 -B "$p/map.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```

Initial export adds --write and captures stdout in [offline.log](offline.log).
Run make catalogue after first registration. Builds use temporary directories
under work/, two jobs, locked offline Cargo, checked overflow, opt-level 3,
16 CGUs, ThinLTO, saved objects, v0 names and a no-op linker. No captured
program or probe executes.
