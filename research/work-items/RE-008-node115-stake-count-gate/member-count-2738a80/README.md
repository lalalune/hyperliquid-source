# RE-008 #3926 — Does the second vote predicate reproduce as a set membership count?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The parent packet established the logical model. This increment supplies an independent
compiled comparison for the second predicate. The registry at this base has the
caller but no consensus window starting at this predicate.

## Reproduce

Run `mkdir -p work && bash research/work-items/RE-008-node115-stake-count-gate/member-count-2738a80/run.sh`
from repository root. The log includes tool versions, FDE checks, both complete
bodies as hex, relocations, GNU disassembly and offline locked Cargo results.
Absolute checkout prefixes and trailing whitespace are removed. Only rebuilt
Rust tests execute. The standalone unit in `src/node115-stake-count-gate/member_count.rs`
uses std and the existing package lock. Compile with overflow checks as in replay.
A direct for-loop at -O with checked addition produced 950 bytes. Factoring out
iterator advance produced 539. Suppressing LLVM loop rotation preserved the
single call site and yielded 511 bytes in two identical objects. These options
reproduce this window without identifying the original build configuration.

## Observations and inference

ELF VAs are half-open. Caller FDE 0x28aa050..0x28aa36e calls 0x2738a80 at
0x28aa2b1 after the first stake test. The fraction load and ordered zero branch
at 0x2738a91..0x2738aa7 precede iteration. The extra member pointer load at
0x2738afe motivates the double reference. At 0x2738b30 the iterator yields a
key copied as 16+4 bytes. Search uses length at +0xe6, 20-byte keys at +8,
and child pointers at +0xe8. Equality contributes one, overflow goes to
0x2738c72. The denominator comes from the member set at +16. The final
UCOMISD/SETA requires strict ordered greater-than. Rust types are inferred.
Tests include last-byte distinctions across multiple tree levels, an exact tie,
its preceding representable fraction, signed zero, empty sets and nonfinite
values. The 1,536 additional differential rows check consistency with the old
model. Binary evidence comes from the independent object comparison.

## Controller registration proposal and limits

Register only `member_count`, 0x2738a80..0x2738c7f, 487/511 raw, 487/487
outside six four-byte object relocations. All 487 single-byte low-bit changes
outside those fields failed equality. Log records the mask offsets, destinations
and hashes. No instruction bytes were supplied to rustc. Offsets 0x87 and
0x1fb reference memcmp and the overflow slot. The former imports GLIBC memcmp,
the latter resolves to 0x1681da0. PC32 offsets 0x196 and 0x1a2 reference
conversion constants, both equal over 16 bytes (first load consumes eight).
Offset 0x1f5 references differing panic metadata, whose target file pointer
relocates to 0x43dae7. PLT32 at 0xb1 calls 0x2387b20, previously matched
in RE-002-node115-wave20-mono-link. The local iterator is 381 bytes versus
534 there. No helper, runtime ABI, panic metadata, whole ELF, protocol
acceptance or new full gate claimed. Next check whether the map iterator
monomorphization can reproduce the helper directly in this compilation.
