# RE-005 · Following VoteGlobal keys through shared Vec map calls

Issue #3912, action-wire, vendored-crates. Static analysis of Linux x86-64
hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses in the node are ELF virtual addresses. Source paths in records.json
are offsets in the compiler dispatcher.

## Recovering the edges

The [Vec map probe](../RE-005-i3912-vec-vote-rmp/README.md) also produces
wrappers with the key supplied by their caller. This study uses the same
offline build without changing its source. An identical wrapper body can
call different writers. Neither its length nor a search for a nearby key
identifies the right compiler symbol.

The source dispatcher has a 114-entry table in its own .rodata section.
For each R_X86_64_PC32 entry the relocation must point to the dispatcher's
text section. Subtracting the table field offset from the addend gives
the local arm start. In the captured dispatcher at 0x46bae40 the table
at 0x7d71e4 contains signed displacements relative to the table base.
The verifier follows each side independently, including jumps to a
length load or directly to argument setup. It compares the key at the
source relocation with the target RIP-relative literal. The source call
relocation selects the wrapper, and the target call supplies the FDE.

Indices 19 through 21 use R9 for the target key and a different argument
layout. They are outside the RDX comparison. The remaining 48 selected
paths reach 11 distinct wrappers. For 344-byte wrappers ECX supplies the
length. For 345-byte wrappers the length is immediate at +140 inside
the wrapper. The LL path establishes one caller of 0x4729020. Another
call at 0x46ce285 is outside this dispatch study and adds no coverage.

## Deciding which functions to count

The first entry, value entry and end routines must each match their
compiler functions outside relocation fields. At 0x4724860 the value
entry has 328 bytes against 338 in the build. All 18 paths into it are
withheld. The accepted 30 paths reach ten wrappers. Their first entry
is 0x41b54b0, end is 0x41abc10 and reserve is 0x43bd910. Both allocator
slots and the unwind PLT target are checked. Each wrapper's 16-byte
exception table is compared separately and contributes no code bytes.

Of 11 wrapper candidates, ten are registered and one excluded by its
callee. Of ten registered windows, zero are raw-equal, ten match outside
relocations and zero are unmatched. All ten have separate source symbols.
3,163 of 3,443 bytes agree raw. All 3,163 non-field bytes agree. Every
byte is mutated individually to check the comparison and destination
tests. The 70 fields are actual object relocations. No original type
identity, whole-module percentage or acceptance gate change is inferred.

## Reproduction

Use the pinned node, make fde-index, Python Capstone and Rust 1.95.0
with x86_64-unknown-linux-gnu installed. Run from repository root.

    p=research/work-items/RE-005-i3912-vec-vote-joins
    python3 "$p/verify.py" > /tmp/vec-vote-joins.log
    cmp /tmp/vec-vote-joins.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_vec_vote_joins_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check

Normal replay compares the files. The optional --emit flag regenerates
the compiler archive, evidence, shard and registry index.
