# RE-005 #3907 · Can both usize error slots reach one linked Rust body?

Serialization, Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base b31a9cd661df24e7cdfa5022fd6b4df2a7a43cb7. Replayed on
daf2af7dbd0ac106be236178b25c15abece762cf. Static ELF comparison
and independent Rust tests. The captured image is only read as data.

## Evidence

The upper-reader-link probe generated three GOT cells. The lower usize
reader needs a fourth. The slow calls from 0x2cd7c5a and 0x58213ea
both use 0x64e7f80. On markers 254 and 255 the lower fast reader calls
through 0x64e7f88 at 0x2cd7c72 and 0x2cd7c8a. Its upper sibling uses
0x64e7f78. Both slots carry RELATIVE addend 0x5822700.

The new lower.rs instantiates a generic reader with SliceReader. It
shares the parent harness slow path and calls a separate Rust crate
for fast rejection. LLD identical code folding merges the two error
bodies while retaining distinct GOT entries for the two symbols.
No field is patched or masked. Section positions are supplied to LLD.
This is one sufficient build arrangement. Original crate structure
and linker options remain unknown.

| Role | ELF VA | FDE bytes | Table VA |
| --- | --- | ---: | --- |
| lower u32 | 0x2cd79c0 | 243 | 0x60be7c |
| lower usize | 0x2cd7bb0 | 229 | 0x60be9c |
| upper usize | 0x5821340 | 229 | 0x935bec |
| slow u32 | 0x5822490 | 293 | 0x935c14 |
| slow usize | 0x5822710 | 316 | 0x935c34 |
| shared rejection | 0x5822700 | 14 | none |

Two builds agree. Unlinked text matches 1,252/1,324 bytes. Linked
text matches 1,324/1,324 across six parsed FDE ranges. The 15 call
instructions use four GOT cells (32 bytes plus matching relocation
records). All five tables match (80 bytes). offline.log includes the
target bytes, object differences, call sites, case destinations,
compiler versions, hashes and controls.

## Controls and behavior

- Without folding, making room by moving the following slow section
  32 bytes yields distinct error destinations 0x5822700 and 0x5822710.
- Moving the generic to the crate root swaps the slow GOT destinations.
- A default literal arm instead of an explicit 0..=250 range produces
  223 text bytes and 20 table bytes. The initial concrete SliceReader
  trial with an explicit range had the right size but reversed the
  cursor addition and remaining-length subtraction.
- check.rs tests the fast cutoff and marker consumption, nonminimal
  widths, every truncated extended payload and charge overflow versus
  a retained over-limit charge. Expectations follow the #115 traces
  in [field1-5](../../RE-005-node115-field1-5-varint-reader/README.md).
  The tests run only the independently compiled Rust test binary.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, rustc 1.95.0 and bundled LLD 22.1.2 on x86_64-unknown-linux-gnu

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/split-reader-link
    python3 -B "$d/replay.py" >work/split-reader-link.log
    cmp "$d/offline.log" work/split-reader-link.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Direct rustc, edition 2021, opt-level 3, overflow checks, v0 symbols,
no Cargo dependencies. replay.py imports the sibling upper-reader-link
comparison and builds the parent MIT fork harness with lower.rs added
to a temporary caller_a.rs copy. lower.ld retains three fast roots.
The comparison PIE is never run. Unwind sections are discarded in the
probe. Four functions overlap the upper link, and all six already have
windows. No additive credit, registration or gate requested. Next
resolve the separate u64 slow and rejection slots at 0x64e6c38/40.
