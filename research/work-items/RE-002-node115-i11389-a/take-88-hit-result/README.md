# RE-002 #11389 · What survives the 5000-row address result limit?

Foundation and info-api. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 47451a7d5d7776cc8cd3ceeead8a87ebbc9fb3b9. Static ELF VAs.

## Evidence

The earlier [guard analysis](../take-88-guards/README.md) ended with
suffix ownership. Follow the successful return in [0x2f10640,0x2f10aa7).
The call at 0x2f1092b collects rows. Its length at rsp+88 goes into
callee-saved r14 before either sort. At 0x2f1094e r15 gets the byte
length from group+16. Zero selects pointer 1 without allocation.
Otherwise the caller requests that length via slot 0x64df480
(RELATIVE 0x6355830), checks for null and copies from the pointer
at group+8 through 0x64df508 (memcpy@GLIBC_2.14). Failure passes
alignment 1 and length to slot 0x64df498.

Both arms check the low byte saved from r8d. Zero moves the collected
triple directly to rsp+48. Nonzero calls 0x2eea5d0 with allowance
5000. At 0x2eea672 the output pointer delta divided by 8 is multiplied
by the inverse of 11 modulo 2^64, yielding the number of 88-byte rows.
At 0x2eea6cc this becomes the length at rsp+64 in the caller.

| Returned byte offset | Successful value |
|---|---|
| 0, 8, 16 | byte length, new pointer, byte length |
| 24, 32, 40 | row capacity, pointer, retained length |
| 48 | r14, original collected length even when limited |

The bytes may represent text. The code establishes no encoding.
Total counts collected rows and says nothing about pre-filter size.

## Implementation and comparison

result.rs uses the MIT Output, rank and allocator models from
take-88-vector-pad. Follow the 404-byte finish object's relocations
into its own build, respecting object-local symbols. Two builds
per setting. No masks. The actual caller includes lookup and filtering.
The probe emits an allocation shim and mallocx with zero flags. Its
clone call sequence and full caller do not match.

| Child VA | Four CGUs | Six CGUs |
|---|---|---|
| 0x2eda1b0 | 365/365 raw | 365/365 raw |
| 0x2f12b90 | five fixed differences | 76/92 raw, 92/92 placed |
| 0x2eea5d0 | 316 vs 308 bytes | 320 vs 308 bytes |

The destructor uses four S+A-P fields for slice, two releases and
resume. Omissions and per-byte flips fail. Both Take objects first
differ at offset 199. Preserve both full extents without prefix credit.

## Reproduce

Run from root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. offline.log records options, inputs,
object hashes, bytes, disassembly and assertion results without thread IDs.

    make fde-index
    p=research/work-items/RE-002-node115-i11389-a/take-88-hit-result
    python3 "$p/replay.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Only reconstructed tests run with the system allocator. All 90 cases
pass with both map variants, tied keys, spare capacity, lengths around
20 and 5000 and buffers through 4097 bytes. Changing the limit to 4999
fails against the decoded immediate. Returning retained length instead
of total fails at 5001. No extra registration or gate. Next compare
the full Take cleanup in this Output build against the prior ThinLTO
stand-in and resolve the first difference at 0x2eea697.
