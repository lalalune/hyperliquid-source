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

## Consumer propagation before indexed cleanup

Base 23bd1b1fdba1144bea249e9130889e073965a583. Same setup as above.

```bash
for script in trace return_path; do
  PYTHONPATH=$P python3 -B "$P/consumer/$script.py" | diff -u "$P/consumer/$script.log" -
done
PYTHONPATH=$P python3 -B "$P/unwind/consumer.py" | diff -u "$P/unwind/consumer.log" -
```

Previously only the outer handler was known. consumer.log binds two FDEs
and all 28 cleanup-only or no-pad rows at 0x427802 to the six selected
call instructions from the sibling consumer packet. The encoded table
length occupies two bytes. A zero pad and an absent row are distinct.

* The slow length decoder, indirect allocator at 0x616c17a and array
  new at 0x616cd21 have explicit zero pads. In particular, the six-byte
  indirect call ends exactly at the first exclusive upper bound. If
  allocation throws a propagating C++ exception after a null DCtx return,
  no local cleanup is selected before the outer D2 path. This can precede
  the first context read even for a successfully decoded length.
* At 0x616c39b status creation has a pad leading to string disposal
  and resume at 0x616befa. The earlier 0x616c34c call is in a gap.
  This evidence does **not** establish propagation from that call.
* The Zstd call has a separate pad testing the saved output at RBP-0xf8.
  Both modeled arms resume at 0x616bf94, one via 0x6167cb4. No direct
  holder destruction occurs in these walks. This describes exceptional
  dispatch only, without converting a null access to an exception.

Three PLT entries resolved via RIP-relative GOT addresses and ELF
JUMP_SLOT symbols. Seven one-bit controls rejected. Same assumptions as
above, including ordinary unwinder behavior and no intervening termination.
No proof any selected call throws, no indirect target identity, dynamic
symbol binding, new registration or full gate. Next ask the controller
how to represent a factory exception separately from a returned holder
and a later consumer exception.
