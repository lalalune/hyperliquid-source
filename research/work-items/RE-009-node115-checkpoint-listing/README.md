# RE-009 · Listing checkpoint directories and other paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage work.
Only the independent Rust rebuild runs. The target is read statically.

## Distinguishing the two wrappers

The [checkpoint scanner](../RE-009-node115-checkpoint-scan-errors/README.md)
calls slot 0x64e0968 at 0x4468eae. Two calls at 0x38c4205 and 0x38c5836
use 0x64e09d0. The caller at 0x595b520 uses both in that order.
The slots resolve to 0x1501290 and 0x15021d0 respectively. Both bodies
open a ReadDir, convert the open error through 0x14cc980, or construct
a sorted set of pairs through 0x15b5b00. Both pass the address of the
input slice to the iterator. The capture in main.rs models this layout.
The mapper has no established use for the captured contents.

The only distinguishing call is at +0xa8. Following 0x15b58c0 and
0x15b59e0 through their +0x42 calls reaches 0x153f470 and 0x1540a40.
At +0x68 and +0x1d0, the first tests bit zero of byte 24 then jumps
on nonzero to keep the string. The second compares against 1 then
jumps on inequality. The rejected path releases the string. The verifier
checks both iterations on each side, including the equivalent test and
jump-on-zero in the second rebuild. Swapping the wrappers would pass
a comparison that ignored the call operands.

The common collector calls 0x153f900. Its first and subsequent entries
go through 0x150bad0. The observed join, metadata and UTF-8 calls support
full paths, directory status following symlinks, and omission of invalid
text. A metadata error gives false, so a dangling symlink survives in
the second set. A failed entry is skipped. The row stride is 32 and
0x15b5ba7 compares the length against 21 before choosing insertion
sort or driftsort. Bulk build allocates a 0x170-byte leaf before
0x14994f0. Its panic paths reference four locations in alloc's
collections/btree/node.rs. Source identifiers and types are inferred.

## Reproduction and limits

Run `bash research/work-items/RE-009-node115-checkpoint-listing/check.sh`
at the root with locked dependencies cached and Capstone 5.0.7.
The two target directories in validation.txt use Rust 1.95.0, release
ThinLTO, overflow checks and saved ELF objects. The fresh local fixture
checks a missing parent, empty sets, reverse creation order, counts
around the sorting cutoff and tree capacity, invalid bytes, live and
dangling symlinks, and the 002/2 alias retained twice after numeric
normalization. Entry-level read errors were inspected statically.

records.json includes complete FDE bytes, live symbol sizes, individual
relocation fields, destinations and raw comparisons against rebuilt.hex.
Only four-byte ELF relocation operands are masked. The verifier checks
the signed displacement separately and rejects an XOR of one at each of
4,915 byte positions. Two first-party wrappers account for 406 bytes.
Five library specializations account for 4,509 bytes, counting the
FnMut wrapper with its inlined mapper under core. No shared helper
already credited elsewhere is registered again.

## Shared stable sorts

The default build emits direct driftsort calls. Its three set collectors
are one byte shorter than their targets. In the second experiment
build_sorted.py takes the same Cargo dependency artifacts and builds
sorted.rs with crate-scoped RUSTC_BOOTSTRAP for -Zshare-generics=yes.
The program uses ThinLTO with LLVM inline threshold 210. These settings
reproduce the observed call boundaries. Original build flags remain
unknown. The normal build needs no unstable options.

The 32-byte pair collector at 0x15b5b00 reaches 0x152d4b0 through
0x64e0e60. Both 24-byte projections at 0x15b58c0 and 0x15b59e0 use
0x64e0e58 to reach 0x152d390. The rebuilt GOT references name the tuple
and string driftsort specializations respectively. The three complete
FDEs now match with 712 raw equal bytes out of 790. The separate
shared-records.json and shared-rebuilt.hex keep the original negative
results intact. Repeated matches for both wrappers and the mapper
receive no additional credit. Each credited position is mutation tested.

The two builds together cover ten distinct FDEs and 5,705 bytes,
including 5,299 library bytes. The existing rust-alloc entry at 0x14994f0
already covers 2,330 bytes. The nine additional windows cover 3,375
bytes, with 3,099 raw equal and 73 four-byte relocation fields. The
wrappers account for 406 first-party bytes and the library specializations
for 2,969 bytes. Both projected vector collectors still
differ at 864 or 974 rebuilt bytes against 832, including differences in
register allocation and spills. These are excluded. Callee identities
beyond the matched bodies, unwind data, linked layout, and full storage
identity remain open.
