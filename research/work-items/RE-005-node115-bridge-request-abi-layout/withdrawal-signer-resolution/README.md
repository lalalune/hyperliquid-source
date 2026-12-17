# RE-005 #3917 bridge withdrawal signer resolution

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 442f5a50313c908a08a8207d7f637e507fab216c.

## Reproduce

From checkout root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-signer-resolution/run.sh`.
The script and [offline.log](offline.log) record versions, source hashes,
lock, flags and offline output with checkout prefixes and trailing spaces
removed. Only reconstructed code runs. The existing staking_snapshot_members115
interpreter reads ELF bytes as data.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests per profile. Both Rust probes matched all 5,008 records of 256 bytes each.
Proof of change: src/node115-bridge-request-abi/src/stake.rs and lib.rs now provide the producer of the second reply previously injected into withdrawal_reply.
Runtime logs: [offline.log](offline.log)

The log binds FDE extents, file offsets, body digests, raw instructions
and caller RELATIVE slot. ELF VA 0x44d748f reads history+0x58 before
0x44d749a passes that epoch and the separate address to 0x36ca5b0.
As in staking-snapshot-members-115, ring stride 104 and tree iterator
0x37c5530 give address offsets 64 and 32 relative to row and value
respectively. The match edges at 0x36ca838 and 0x36ca8f6 resume scanning.
Descending logical key search gives the same last match for sorted unique
keys. The independent Rust map models both representations.

The interpreter now starts with 112 varying bytes instead of 64 fill
bytes. Compare all helper bytes, all caller bytes and saved key or zero.
The success comparison at 0x44d74be leaves caller output untouched.
Failure forwards all bytes via 0x44d75d9 through 0x44d7624 including
the overlap at 96. Missing epoch also clears the qword at +8. See
withdrawal-reply-gates for the independent store map. Counts and
unmasked digests are in the log. Reverse insertion, 74 first-match
counterexamples, alias epochs and all 160 single-bit address changes
across four representation pairs test ordering and comparison width.

No native padding validity, malformed containers, signature recovery,
compiler identity, window or gate claimed. Next bind the same active
validator rows to both lookup and threshold in the registered caller.
