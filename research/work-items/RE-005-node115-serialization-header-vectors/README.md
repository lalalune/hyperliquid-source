# RE-005 #3929 · BlockHeader hash vectors through allocator dispatch

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 313b269f34. Static comparisons only. No registry or gate changes.

## Question

Can both 554-byte vector near misses in the [header builds](../RE-005-node115-serialization-header-clock/)
be resolved while retaining the timestamps, callback implementations and
unwind tables? Which functions do the vector growth calls actually reach?

## Observations

| Reference | Lower | Upper |
| --- | --- | --- |
| Header call site | 0x282db3f | 0x5b566ff |
| Header start | 0x2cdc130 | 0x59d5ea0 |
| Hash callback load | 0x2cdc1c7 | 0x59d5f04 |
| Hash wrapper | 0x2e4c0d0 | 0x4e182e0 |
| Fixed array reader | 0x2cd7ca0 | 0x5821430 |
| Vector call site | 0x2cdc1d6 | 0x59d5f13 |
| Vector start | 0x232c3c0 | 0x5824340 |
| Length reader | 0x2cd7ac0 | 0x5821250 |
| Length reader jump table | 0x60be8c | 0x935bdc |

Both 555-byte bodies call the length reader at field +29, call the
callback through r14 and use GOTPCREL at +350 for grow_one. The prior
554-byte candidates had a direct PLT32 call at +349. Both target calls
use slot 0x64e4fe8, whose RELATIVE addend is 0x5962b60. That 100-byte
helper sets alignment 1 and element width 32, calls 0x5963650 at field
+54 and reaches handle_error via 0x64df498. The 233-byte callee's four
GOT references resolve as follows.

| Field | Symbol | Slot | Destination |
| --- | --- | --- | --- |
| +111 | _rjem_rallocx | 0x64df580 | 0x635a790 |
| +125 | _rjem_realloc | 0x64df588 | 0x635a7a0 |
| +168 | _rjem_mallocx | 0x64df590 | 0x63577f0 |
| +179 | _rjem_malloc | 0x64df480 | 0x6355830 |

The upper call at 0x59d5ebc reaches the 141-byte address reader at
0x581fec0. This reader, both 115-byte fixed arrays and the shared error
constructor match raw. The other 19 functions qualify after excluding
only the 112 zero PC32, PLT32 and GOTPCREL four-byte operands with
addend -4. All field destinations are checked. The two builds share six
identical records, counted once by VA. In total there are 23 FDEs,
16 distinct compiler hashes, 8,808/9,212 raw bytes and 8,764/8,764 fixed
bytes. All 749 CFA and 143 LSDA bytes match across both builds.

[offline.log](offline.log) lists start, exclusive end, raw equal, size,
fixed equal and field count. [records.json](records.json) retains bytes,
unwind programs, symbols, helper results, target hashes, references,
tables, source locations and rejected variants.

## Interpretation and controls

[vectors.py](vectors.py) moves the hash type and a second Vec consumer
into the probe library, following the separate grow host in
[the container experiment](../RE-005-node115-bincode-fork-container-unwind-records/).
The real locked tikv-jemallocator replaces the header probe shim.
[reserve.rs](reserve.rs) keeps three additional capacity operations
visible. These layouts are compilation controls. They do not establish
node data types. The [20-byte probe](../RE-005-node115-serialization-address20-reader/)
motivates advancing the slice before copying into a fixed array and
mapping octets. Ordinary variable-width reads retain their prior order.

* Replacing reserve with reserve_exact retains the upper header and
  vector but yields a 38-byte grow_one calling grow_amortized.
* Substituting an ordinary 16-byte-aligned array for the aligned type
  retains the 100-byte grow_one but yields 206 bytes for finish_grow.
  Both explicit alignment comparisons against 17 disappear.
* The lower build uses ordinary Rust. The upper build extends the
  [tag experiment](../RE-005-node115-serialization-header-clock/variant.py)
  to varint_decode_u64_slow as well as varint_decode_u32_slow and
  invalid_varint_discriminant. Removing just the u64 annotation retains
  the vector body but gives 26 LSDA bytes versus 21. The internal
  rustc_nounwind attribute and RUSTC_BOOTSTRAP=bincode_fork apply only
  to the temporary upper probe library. This measures compiler behavior.
  It establishes no safe unwind guarantee or original build flags.

Controls also reject byte changes, shortened extents, altered CFA and
LSDA, dispatch-table mutations, wrong tag comparisons and cleanup edges.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
Capstone 5 and rustc +1.95.0 (59807616e, LLVM 22.1.2). Initial capture
used --write. Each replay checks two independent sets of five builds.
The existing locked offline probes provide chrono 0.4.38 with its
vendor path remap and tikv-jemallocator 0.6.0. The fork and support
rlibs use one codegen unit, the PIE node rlib sixteen and the ThinLTO
consumer four. The script retains the prior phase-specific LLVM options,
opt-level 3 and overflow checks. Expected warnings cover chrono's bench
cfg and rustc's internal attributes. No generated or captured node runs.

~~~sh
p=research/work-items/RE-005-node115-serialization-header-vectors
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/vectors.py" >work/header-vectors.log
cmp "$p/offline.log" work/header-vectors.log
python3 -m pytest -q tests/test_serialization_{datetime_decode,upstream_seq_varint,timeout_inline_votes,i3929_vec_decode}_115.py
~~~

## Remaining gaps

Both refund panic records differ. The lower and upper target references
to 0x642e2a0 and 0x64b0ff0 resolve to z_forks/bincode-fork/src/de/decoder.rs
line 93 column 13. The probe records bincode_fork.rs at lines 175 and
188. The upper tag and vector still need a joint ordinary Rust build.
QC, timeout, drop and other off-path helpers, allocator internals,
panic and unwind implementation bodies and final ELF placement remain
outside these totals. No vtable operand was identified in this set.
