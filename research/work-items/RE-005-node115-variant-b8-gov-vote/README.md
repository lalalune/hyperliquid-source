# RE-005 #3912 · GovVote multisig admission and result

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `618e53e96b160930253c074b1b928e08c65ece08` the only literal
`44f5790` reference under research, src and tools was the dispatch inventory.
The signing-digest packet left callers and nonce checks open. This traces one
of the 20 immediate destinations through its four guards to a known wrapper.

## Reproduce

From repo root with `make index fde-index` outputs present, run
`bash research/work-items/RE-005-node115-variant-b8-gov-vote/replay.sh`.
[offline.log](offline.log) contains the base search, linked ELF VAs, raw
instructions, relocation, prior layout and display rows, and Rust results.
Static only. The script runs independent Rust tests and mutants under
`work/3912/b8`. No captured code runs.

## Observations

At 0x36c3180, 0xb8 minus 0x86 selects index 50. The dword at 0x79b1e8
adds 0x2f28292 to 0x79b120, yielding 0x36c33b2. After RSI advances by
eight, 0x36c33cb calls through 0x64e8e38 (RELATIVE to 0x44f5790).
The complete 335-byte unwind range ends at 0x44f58df. The following
tests at 0x44f580e..0x44f5832 return the first failing status as a
little-endian word at the output pointer. P is advanced RSI, C is R9.
Descriptions infer meaning from the matching error-display and wrapper rows.

| Failure in order | Status | Interpretation |
| --- | --- | --- |
| DL differs from byte P+0x48 | 0x93 | Chain mismatch |
| Byte C+0x18 has bit 0 set | 0x15 | Vault restriction |
| Qword C+0x10 differs from P+0x40 | 0x60 | Nonce mismatch |
| Qword C+0 is nonzero | 0x90 | Expiry unsupported |

The method prepares a record at rsp+0x30 before checking these conditions.
Its first 0x48 bytes come unchanged from P (including id at +0x20 and
nonce at +0x40). The 20-byte inputs at RCX and R8 occupy +0x48 and
+0x5c respectively. Bytes P+0x48 and P+0x49 move to +0x70 and +0x71.
Only on pass does 0x44f5853 call 0x46e5ab0 with local reply storage,
the seventh argument and the record. At 0x46e5acc the record goes to
0x442fe20 in RSI. The six [wrapper fields](../action-wire-signing-digest-115/layouts.tsv)
identify the two inputs as payloadMultiSigUser and outerSigner, followed
in memory by chain and choice. This independently supports the GovVote
crosswalk label and distinguishes this path from wrapper 0x4431640.

Reply byte 0 equal to 1 produces 0x7e and copies reply[8..16] to
out[8..16]. Otherwise 0x44f587b onward gathers 6 + 8 + 6 bytes from
reply[1..21], stores them at out[3..23], sets out[2] to 1 and emits
0x1a2. The dispatcher copies out[2..23] with overlapping loads before
testing 0x1a2 at 0x36c33f0. Only equality takes the path to 0x36c4cbb.

## Comparison and limits

[check.rs](check.rs) models initialized bytes and reads the six status
immediates from .text (file offset VA minus 0x1000). Both optimized tests
passed across all 16 fault masks and synthetic replies 0, 1, 2 and 255.
Changing the vault bit, dropping the high nonce byte or treating all
nonzero replies as errors each failed the corresponding test. Fixtures
exercise byte routing without assuming valid selector or reply domains.
Branch and copy semantics are manually traced. No runtime differential,
compiled-byte comparison, normalization, component ownership or gate claim.
Next trace which replies 0x46e5ab0 can produce and how it uses argument
seven. Signer recovery and end-to-end replay protection remain open.
