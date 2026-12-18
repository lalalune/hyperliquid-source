# RE-005 #3929 · Timestamp paths in the two BlockHeader decoders

Serialization. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 57bf0b7dbd. Static comparison only. No new registry or gate credit.

## What can be reproduced together?

The [lower header](../RE-005-node115-serialization-header-inline-address/)
and [upper header](../RE-005-node115-serialization-header-pair/) each
match with the [timestamp readers](../RE-005-node115-serialization-time-readers/)
in their respective builds. The lower header uses one compiled u32 reader
for both the timestamp fraction and the BlockParent tag. The upper target
also shares a reader, but the default upper header probe has separate
symbols and fails the tag comparison. A second experiment reproduces
both bodies under a specific assumption about unwinding.

| Observation | Lower | Upper |
| --- | --- | --- |
| Caller FDE and call | 0x282daa0 at 0x282db3f | 0x5b56660 at 0x5b566ff |
| Header, exclusive end | 0x2cdc130..0x2cdc7d1 | 0x59d5ea0..0x59d6516 |
| Timestamp call | 0x2cdc1ff | 0x59d5f3c |
| Timestamp | 0x26e2c30..0x26e2e73 | 0x4ece880..0x4eceac3 |
| Seconds, RELA at +67 | 0x2935ae0..0x2935c45 | 0x5659e00..0x5659f65 |
| Fraction, RELA at +98 | 0x2cd79c0..0x2cd7ab3 | 0x5821150..0x5821243 |
| Header tag call to same VA as fraction | 0x2cdc230 | 0x59d5f80 |
| Seconds dispatch table | 0x5fdc8c | 0x928918 |
| Fraction dispatch table | 0x60be7c | 0x935bcc |

[headers.py](headers.py) checks the header RELA symbol against the
compiled timestamp entry, then walks the latter's object references.
Each dispatch table's four PC32 relocations must match the target's
instruction boundaries. The same GOT slots reach the shared short u32
and u64 readers at 0x5822490 and 0x58225c0. The error specializations
land at 0x5822700. Calendar conversion at 0x1628f50 has two matching
tables and four matching Location records after the chrono path remap.
The four shared records must agree across both builds before deduplication.

[records.json](records.json) retains object bytes, headers' CFG and
cleanup paths, symbols, raw comparison counts, FDEs, unwind bytes,
relocations and data. [offline.log](offline.log) lists start, exclusive
end, raw equal, extent, fixed equal and field count. Across 12 different
FDEs there are nine compiler body hashes. One raw match and eleven
relocation-qualified comparisons give 6,422/6,710 raw and 6,398/6,398
outside 78 four-byte fields. Only zero PC32, PLT32 and GOTPCREL operands
with addend -4 are excluded. Linked destinations are checked separately.
All 448 CFA bytes and both 48-byte LSDAs match. Each address is already
registered, including the exact-copy timestamp and three dependency
addresses. The two builds do not establish a single linked image.

## Build and controls

Run from the repository root with Python 3.12, Capstone 5 and rustc
+1.95.0 (59807616e, LLVM 22.1.2). Initial capture used --write.
The verifier independently compiles the two headers and a negative
control twice using frozen offline chrono 0.4.38, four cargo jobs,
the prior jemalloc shim, support and header probes, split signed
and unsigned bincode readers and the peer-chain cold roots. Only
generated probe sources change in temporary directories. The support
rlibs use one codegen unit, the PIE node rlib uses sixteen and the
ThinLTO consumer uses four. Both retain overflow checks at opt-level
3. The lower build imports the concrete address reader. The upper
build disables common sinking in SimplifyCFG for the node rlib.
The final consumer limits phi growth to zero as in the prior probes.
The module and optimization choices are hypotheses. No binaries run.

~~~sh
p=research/work-items/RE-005-node115-serialization-header-clock
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/headers.py" >work/header-clock.log
cmp "$p/offline.log" work/header-clock.log
python3 -B "$p/variant.py" >work/header-variant.log
cmp "$p/variant.log" work/header-variant.log
python3 -m pytest -q tests/test_serialization_{datetime_decode,upstream_seq_varint,timeout_inline_votes}_115.py
~~~

Twelve substitutions of sibling destinations must fail, including
swapped table addresses. Controls also change body bytes, lengths,
CFA, LSDA, the enum comparison, cleanup destinations and table bytes.
Using u32::decode directly for the upper tag gives the same compiled
243-byte reader as the fraction, but the header grows from 1,654 to
1,677 bytes. Keeping the local variant reader restores the header
and leaves the tag at 235 bytes. Both failed bodies are retained.

## Upper tag experiment

[variant.py](variant.py) keeps the local tag entry and removes its
private copies of the cold helpers. Both it and the fraction now call
the generic bincode helpers. This yields the correct 243-byte tag in
all four builds. The checker verifies its complete unplaced bytes,
table references, GOT symbols, CFA and FDE against the fraction at
0x5821150. These are two symbols for one target extent.

Following the [vector experiment](../RE-005-node115-serialization-vector-unwind/),
the optional experiment uses RUSTC_BOOTSTRAP=bincode_fork only for the
temporary fork rlib. rustc warns about the internal rustc_nounwind
attribute. Bit 0 applies it to invalid_varint_discriminant and bit 1 to
varint_decode_u32_slow. With neither or either alone, the header is
1,677 bytes. Only both together yield the matching 1,654-byte header
and its 48-byte LSDA. All eight function bodies then equal the earlier
upper path's compiled bytes. See [variant.json](variant.json) and
[variant.log](variant.log) for the two-build capture and controls.

This is a compiler sensitivity test. It does not establish that these
annotations were used or that the functions can safely promise never
to unwind. No production code adopts them.

## Remaining gaps

The upper tag still needs a joint match with ordinary Rust semantics. Both vector readers
are 554 versus 555 bytes. Lower QC and timeout are 653/985 and 902/1,183.
Upper address, timeout and drop are 127/141, 902/886 and 272/262.
Other outside helpers, formatter and panic implementations, allocator,
unwinder and final ELF placement remain outside these totals. No vtable
operands were identified in the twelve functions. Next test whether ThinLTO can infer the
same unwind facts from visible cold bodies while retaining GOT calls.
