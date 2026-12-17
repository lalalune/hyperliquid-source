# RE-010 #3914 · Object member address_to_nonce_set

l1-shared Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7679206001d93b85f2e933d6545699ce329eaca5.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/named-nonce-field/replay.sh`.
offline.log includes versions, source and lock hashes, raw bytes and the
scanner relocation. Only rebuilt Rust runs. The outer-array replay supplies
the parent FDE and exercises the downstream decode chain.

## Evidence

Selected blocks of ELF VA 0x1ed1180..0x1ed3f0e (.text VA minus 4096,
.rodata VA equals offset). The parent advances past a quote, clears scratch
length, then calls through 0x64e08f8 relocated to strict scanner 0x5c56b60.
Length minus 13 indexes the signed jump table at 0x5d0e1c. Only length 20
lands at 0x1ed13fd. After the user_to_extra_agents comparison misses, the
second PCMPEQB pair compares 16 bytes and a zero-extended dword with data
at 0x451240 and 0x4526f0. PAND and a full mask select address_to_nonce_set.

At 0x1ed1460 a non-sentinel slot at rsp+0x120 branches to 0x1ed3585 before
looking for a colon. The formatting path independently references the same
20 bytes at 0x5d2e3a and duplicate-field data at 0x43351a. Exhaustion and a
wrong delimiter select 3 and 6. The colon advances reader+40 before the
call at 0x1ed1953. A sentinel result bypasses installation. Success replaces
the 72-byte temporary at rsp+0x3b8 and marks the slot with its first word.
On the finalization path reaching 0x1ed2568 a missing slot constructs a
collection with zero count, while a present one copies the saved collection.

## Implementation and comparison

Previously the array had no named consumer. NonceField in
src/node115-nonce-key-decode/sequence.rs models the selected member after
its opening quote, including escaped spellings, presence independent of
length and successful finalization. Other names return None to the caller.
All 14 debug and release tests pass. Each of 20 positions is replaced with
each of 128 escaped ASCII values. All 2560 decisions agree with the extracted
lane comparison. Truncating the tail load changes 20. All 256 byte choices
before a colon agree for each presence state. Omitting the presence guard
changes 256. Cases also exercise malformed names, value failure, suffixes
and explicit empty collections.

## Limits

Static semantic comparison under the nested packets' allocation and reader
premises. No whole object validation, native error ownership, hash seeds,
two-build machine comparison, masks, ABI equivalence, gate or registration.
Next recover the positional index and omission behavior at 0x1ed2a5b.
