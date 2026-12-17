# RE-005 timeout certificate decoders at 0x2e3c6c0 and 0x5968f10

Serialization, #3929 / #3907. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `33442bde49` plus the [grouped decoders](../RE-005-node115-serialization-grouped-records/README.md)
and [QC specialization](../RE-005-node115-serialization-qc-inline-votes/README.md).
Static analysis of the two [caller frontier](../RE-005-node115-serialization-caller-frontier/census.json)
entries. No acceptance gate requested.

## Evidence

Addresses are ELF virtual addresses. The two complete .eh_frame ranges
also agree with .eh_frame_hdr. Both have a unique same-size match after
masking only their own object relocation fields.

| Range, exclusive end | Direct call sites | Raw equal | Equal outside RELA | RELA count |
| --- | --- | ---: | ---: | ---: |
| 0x2e3c6c0..0x2e3cb5f | 0x2b6b214, 0x2cdc370 | 1124/1183 | 1123/1123 | 15 |
| 0x5968f10..0x5969286 | 0x59d60ec | 846/886 | 842/842 | 11 |

Each routine reads a u64 at +0x25, then calls its own QC decoder at
+0x40. The +0x119 LEA supplies the row reader in RDX for the +0x128
vector call. The first specialization pairs 0x2935960 with 0x232c8a0,
the second pairs 0x5820c70 with 0x58258f0. Both compare against tag
18 on the primitive and vector results and use 0x8000000000000001 for
the outer error. On success the first input word lands at output +136
after the QC and timed votes. See the [timeout reader](../RE-008-node115-consensus-timeout-reader/README.md)
for the 104-byte row stride, limits and signature layout.

The inline path dispatches at 2 and 21 rows, deduplicates at 0x2e3c83f
and tests the retained count against 64 at 0x2e3c856. The other path
calls 0x4dbf950 for the same operations. The reconstruction uses stable
address order and swaps equal adjacent records before removal, retaining
the last timed vote. Up to 64 unique entries use a deque. Larger inputs
use a BTreeMap. These types and source boundaries are inferred.

On vector failure a previously constructed QC must be released. In the
first body the cleanup loop calls 0x2448aa0 at 0x2e3cac6. Unwinding
uses 0x2df8ec0, which also calls 0x2448aa0. The second body instead
pairs 0x51dda90 with 0x5953240. The two compiled QC drop routines
have many matches under relocation masking. Their caller references,
iterator destinations and deallocator tail jumps disambiguate the two
comparisons here. No vtable call occurs in the selected decoders.

## Implementation and comparison

[timeout.rs](timeout.rs) extends the QC packet's Rust implementation
and [timed.rs](timed.rs) adds a separate timed sort specialization.
[rebuild.py](rebuild.py) replaces the QC comparison entry point with the
timeout entry point in a temporary compilation unit. Taking the iterator
next function address causes both cleanup paths to share dying_next.
Without that second consumer the first decoder is only 1058 bytes.
The second build keeps Votes::decode and TimedVotes::from_vec out of
line and uses 10 codegen units. At 16 it produces 902 bytes. These are
comparison settings. The original compilation partition is unknown.
An early build with absolute temporary source names varied the LLVM
symbol suffix of dying_next. Relative input paths made the complete
records reproducible without stripping any suffix.

[bodies.bin](bodies.bin) concatenates the six unlinked bodies in
[records.json](records.json) order. Records include raw difference
offsets, body hashes, object symbols and every masked operand. Each
field is four bytes, addend -4, PC32, PLT32 or GOTPCREL. The checker
validates each opcode and #115 destination, the three relative GOT
slots, memcpy GLOB_DAT import, and both nested QC decoders. No operand
placement. The six CFA programs agree after the existing verifier's
terminal padding rule. The three zPLR CIEs agree outside the personality
pointer, whose target slot is checked separately. All 110 LSDA bytes
and the three zR CIEs agree.

The two new serialization comparisons give zero raw-equal bodies, two
relocation-qualified and zero unmatched. Ancillary comparisons receive
no new credit. They cover two 171-byte QC drops, the 289-byte outlined
normalizer and one raw-equal 639-byte dedup helper at 0x2319ad0. Its
identical twin 0x5b2e330 is already measured by consensus.

## Reproduce

Run from the checkout root with rustc 1.95.0, Python 3.12 and Capstone
5.0.7. The script uses the grouped packet's fork source and the Wave 5
allocator shim. It builds only rlibs and objects with opt-level 3,
overflow checks and v0 mangling. The binary crate uses PIE and 16 or 10
codegen units. No captured execution or linking.

~~~sh
p=research/work-items/RE-005-node115-serialization-timeout-inline-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 --version
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest tests.test_serialization_timeout_inline_votes_115 -v
objdump -d -Mintel --start-address=0x2e3c6c0 --stop-address=0x2e3cb5f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5968f10 --stop-address=0x5969286 artifacts/node/115/hl-node
~~~

[offline.log](offline.log) records two fresh builds per specialization,
the two negative builds, six unwind mutations and 30 rejected single-byte
changes at decoder boundaries and all 26 displacement fields. Regenerate
with `--write --controls`, then `--register` and `make catalogue`.

## Remaining gaps

Call destinations alone do not establish transitive identity for the row
and vector readers, allocator, iterator, sort and tree construction. Final
placement, whole-component ownership and the denominator are open. Next
compare the vector callback at 0x5820c70 to its 469-byte FDE.
