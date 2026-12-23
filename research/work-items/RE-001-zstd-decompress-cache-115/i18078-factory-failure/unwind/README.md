# RE-001 #18078 · Which unwind edge returns the shard?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6c45f567c66ba8f7c0919f41e10a68a2bb2ea7ff. Static observations
and conditional SysV/Itanium ABI inference. No captured execution.

## Reproduce from repository root

Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 with assertions enabled.

```bash
set -eo pipefail
P=research/work-items/RE-001-zstd-decompress-cache-115/i18078-factory-failure
python3 -B "$P/check.py" | diff -u "$P/claim.log" -
python3 -B "$P/release.py" | diff -u "$P/release.log" -
PYTHONPATH=$P python3 -B "$P/unwind/edges.py" | diff -u "$P/unwind/edges.log" -
(cd "$P/unwind" && sha256sum -c SHA256SUMS)
```

## Evidence and comparison

Parent claim.log ends the hypothetical factory unwind at resume.
Parent release.log establishes the normal D2 path. edges.log adds
2/2 full call-site tables and three cleanup walks. Link-time VAs,
unmasked instruction slices, full FDE body hashes and raw LSDA bytes.
Caller catalogue label node115-vendor-6112be0 is PutDataBlockToCache.
Both tables omit LPStart and type table, use ULEB128 and action zero.
Lookup uses return IP minus one, including the last byte before each
exclusive upper bound.

* At 0x60fe79e the claim has yet to transfer its result to the holder.
  Landing at 0x60fe7fc tests the initially zero holder+8 and resumes.
  The outer C2 call at 0x6112cc9 selects 0x6113337, which jumps over
  D2. Neither cleanup directly restores a lost claim.
* A null return can still transfer the index at 0x60fe7bc. If the later
  0x6112d1a call unwinds to this frame, pad 0x611332e branches to
  0x61132e2. It reloads the original address spilled at RBP-0xf0 and
  calls D2 once before the common cleanup. For intact (null,index)
  with index != -1 the parent exchange then makes the shard reusable.
  At 0x6112d63 this range ends, before normal D2.

Eight single-bit LSDA and instruction mutations rejected after input
verification. Walks assume intact canary, empty ancillary cleanup fields,
live cache and returning cleanup helpers. No assertion that malloc throws,
that a memory fault unwinds, or that other helpers cannot affect state.
No Rust implementation, relocation or whole-body comparison, registry
credit or gate requested. Next isolate the consumer's own exception
table for calls before the first DCtx use.
