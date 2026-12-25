# RE-001 #18078 · Does a null DCtx survive block dispatch?

Foundation, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b6882fba2cce283677274d5d055de5b84717b43d. Static observation and
SysV ABI inference. From repository root with Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33, assertions on, no captured code execution.

```bash
set -eo pipefail
d=research/work-items/RE-001-zstd-decompress-cache-115/i18078-factory-failure
p="$d/consumer"
python3 -B "$d/release.py" | diff -u "$d/release.log" -
PYTHONPATH="$d" python3 -B "$p/trace.py" | diff -u "$p/trace.log" -
(cd "$p" && sha256sum -c SHA256SUMS)
```

## Evidence and result

Previously the release proof assumed a normal return from 0x616c010.
trace.log hashes three full FDE bodies and shows unmasked link-time VA
slices plus the entire wrapper. Catalogue labels identify RocksDB
UncompressBlockData and ZSTD_decompress_usingDict. Parent release.log
shows RSI pointing to the record at RBP-0x80 with holder at record+0
and kind at record+16 at call 0x6112d1a.

* Both unsigned version arms (<=1 and >1) admit 7 and 64. Decoding
  4/4 relevant signed table offsets gives 0x616c0f0. A one-byte size
  below 128 takes 0x616caa8. A nonzero slow decoder result joins it
  at 0x616c15b. Both output allocation arms converge at 0x616c195
  assuming normal return and valid independent arguments.
* At 0x616c199 and 0x616c1b2 the only holder field consumed here is
  +8. No direct index write or null test intervenes. The output check
  at 0x616c1d4 is after the Zstd call and tests a different pointer.
* Relative to wrapper entry RSP, inner RSP after prologue is -248.
  The +0xe8 load reads the zero pushed at -16. JE skips both helper
  calls. At 0x628cf2c the first context read uses saved RDI +0x7598
  even before the later input size test. With a null DCtx this requires
  a readable low address. Assuming it is unmapped, ordinary execution
  cannot reach the caller's indexed destructor along this path.

This narrows the retry claim to returning paths. No mapping, signal,
exception, callback aliasing or actual failure outcome was observed.
Seven independent one-bit controls rejected after digest verification.
No Rust build, relocation comparison, new byte credit or gate requested.
Next check the zero result at 0x616c142, which bypasses this read.

## Zero-length boundary and indexed release

Second increment based on 74463250e85b8f585f43cea0ea8fbf584befb505.
With the same variables and prerequisites, add this replay.

```bash
PYTHONPATH="$d" python3 -B "$p/return_path.py" | diff -u "$p/return_path.log" -
```

Previously the zero decoder result was an open branch. return_path.log
adds four full FDE listings and error blocks from the same consumer.
The bounded branch walk starts at 0x616c0f0. An empty range gives equal
start and end at 0x616c10b and again at 0x61bd4f7. The decoder returns
zero without reading the range. JE at 0x616c142 bypasses the DCtx load.
Kind 7 calls 0x620dd50, whose constant 0x290a exceeds unsigned 0x31f.
Kind 64 follows JNE then JA on the same comparison flags, then JE
at 0x616cfaa. Both enter 0x616c33b.

At 0x616c368 ESI=2, RDI receives the saved result address and
0x61cf695 stores SIL at offset zero. The result spans RBP-0xb0 through
RBP-0xa1 in the caller, ending before the holder at RBP-0xa0.
The move at 0x60fd035..0x60fd038 copies byte zero to [RBX] before
clearing the source. Clearing source+8 also skips the caller's temporary
free. JNE 0x6112f50 selects D2 at 0x6112f57. Parent release.log
then applies to (null,index), restoring the claim word with no DCtx free.

All four modeled branch combinations (two kinds by two string cleanup
arms) reached RET without a Zstd call. Eight one-bit changes rejected.
Branch choices are explicit static assumptions, including intact canary,
distinct valid objects and normally returning helpers. No proof both
string representations occur, that an empty range reaches this caller
from production, or that subsequent allocations succeed after a null
factory. No new registration. Next question for the controller is
whether to distinguish returned null from a raised exception in the
model, preserving the separate caller-dependent release step.
