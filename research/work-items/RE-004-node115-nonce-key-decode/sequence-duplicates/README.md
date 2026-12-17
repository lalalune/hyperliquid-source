# RE-010 #3914 · Nonce sequence and duplicate keys

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
l1-shared base 1480114e1a23ff9051a0e9790245810a567a9148.
Run `bash research/work-items/RE-004-node115-nonce-key-decode/sequence-duplicates/replay.sh`
from repository root. This includes the sibling tuple replay with the updated
module export. offline.log retains versions, source hashes, ELF VAs and bytes
(.text VA minus 4096 for file offsets). Only independently built Rust runs.

## Evidence

Before this change the parser stopped at one tuple. The newly traced caller
0x2b54560 saves RSI and DL as a sequence descriptor at rsp+0x68. The call at
0x2b54606 returns a tuple at rsp+0x78. The +0x18 word selects error (2^63+1),
end (2^63) or insertion. 0x1dbe700 leaves the end bracket in place, clears
firstness on presence and checks comma only on continuation. The caller copies
the first 20 bytes and the four ring words separately into the arguments of
0x2b6c660. This passes width 20 to 0x2b41610 and calls 0x26eeb60.

At 0x26eec26 each candidate index scales by 64. The compares read 16+4 bytes
at entry offsets 40 and 56. MOVD zeroes the remaining lanes. PAND and
PMOVMSKB require all 16 bits set. On a miss with space, 0x26eee1c onward
appends ring, hash and key and returns 2^63 at output+8. On equality
0x26eee73 copies the previous ring to output+8 and replaces it locally.
NEG/JO at 0x2b546b7 loops only on the sentinel. Ordinary old capacity instead
reaches two overlapping stores spelling "duplicate key" and the error path.
No replaced map escapes on this path. Successful end copies 72 bytes.

## Implementation and comparison

src/node115-nonce-key-decode/sequence.rs projects successful insertions as an
ordered vector with a BTreeSet for decoded equality. The tuple feature takes
the current depth inside the array and returns consumed bytes before the outer
close. Tests include aliases through escapes and zero padding, unsorted keys,
malformed duplicate precedence and trailing delimiters. Eleven debug and
release tests pass. The offline probe varies each of 20 positions over 256
values against a zero key. All 5120 outcomes agree with the lane projection.
Omitting the final byte changes 255 outcomes and changing the mask changes
530. All 512 first/continuation byte cases match the static separator rules.

## Limits

Assumes valid table state, consistent hash routing, successful allocation and
the tuple packet's normal helper premises. The comparison projects candidate
equality and caller outcomes. Hashing, reserve, TLS, allocator effects,
unwind, error ABI and outer array depth handling remain open. No target
execution, machine-code match, normalization, registration or gate claimed.
Next identify the upstream caller setting DL and consuming the outer close.
