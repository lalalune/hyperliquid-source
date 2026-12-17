# RE-009 · #3910 · Duplicate insert status at 0x5f0f2b8

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4517c1339ba8a37d4d49c1a5b0642beeed77f65a`.

The Python model returned the TryAgain message but left all 16 bytes of
a valid reused output buffer unchanged. A caller reading the status byte
could still observe a previous success. The model now writes the six
observed fields and preserves the two padding bytes on each failure path.

## Observations

[Selected disassembly](stores.log) uses ELF virtual addresses.
The output address saved at `0x5f0e8c0` is restored at `0x5f0f2b8`.
Four indirect calls converge there when the low result byte is zero.

| Product slot | Indirect call | Zero-result route |
| --- | --- | --- |
| Direct +0x10 | 0x5f0f317 | 0x5f0f319, then 0x5f0f321 |
| Map +0x20 | 0x5f0f33f | 0x5f0f342, then 0x5f0f344 |
| With context +0x30 | 0x5f0f2ae | fall through 0x5f0f2b0 and 0x5f0f2b2 |
| Without context +0x40 | 0x5f0f17e | 0x5f0f180 jumps to 0x5f0f2b0 |

This includes the direct +0x10 route omitted from the parent packet's
list of boolean checks. The status builder at `0x61cf670` receives
ESI = 13, EDX = 0 and R9D = 0. Its stores from `0x61cf690` through
`0x61cf6ac` write bytes 0 through 5. The message is the 14-byte slice
at `0x448723`, with a zero-length second slice. The pointer at +8 is
cleared at `0x61cf6b0` and set to allocated storage at `0x61cf6ed`.
The model uses the existing Corruption convention of returning the
message separately and zeroing that slot. This does not reproduce a
heap address, allocation failure, or unwinding. No new gate or byte claim.

## Offline replay

Run `python3 -B tests/test_record_insert_115.py` from the repository
root. [Results](checks.log) include the failure on the old implementation
and the successful replay. In independent temporary copies, bypass each
of the three failure stores in turn, zero the padding, change the status
to 2, or retain the prior pointer bytes. All six mutations fail. The test
uses a sentinel pattern, verifies the specific dispatch slot and checks
that the owner and caller counters stay unchanged. The captured ELF was
only read as data.
