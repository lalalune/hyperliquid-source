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
