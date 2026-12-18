# RE-012 #3927 | Startup sampling and the two directory error types

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs throughout. Base 08da7a1a5a. Can one compilation retain
the [parent comparison](../exits/README.md) and the [sampling loop](../../RE-012-node115-startup-sample-5accff0/README.md)
and discriminate the error types even where generic bodies are twins?

## Reproduce

From repository root on Linux x86-64. Rust/Cargo 1.95.0, rustc 59807616e,
LLVM 22.1.2, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. Unmodified MIT
[probe](../probe/node/src/startup.rs) from 64667fec4e, including its reduced
base helpers, vendored anyhow 1.0.86 and allocator. Cargo.lock SHA-256
`bef505e465f8e1b2db18fda819bf38aa9cd472f7c98f509784e0fce8fffb3096`.
Use fresh paths. Both offline builds use linker=true for the final crate.
Neither the probe nor the capture runs.

```sh
p=research/work-items/RE-012-node115-startup-end-height-rebuild/joint
bash "$p/build.sh" work/clean28A controls
bash "$p/build.sh" work/clean28B
python3 -B "$p/check.py" work/clean28A work/clean28B
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the replay. [graph.json](graph.json)
retains raw code, exact symbols, RELA fields, FDE records, decoded CFI,
LSDA bytes, table references, type constants and control hashes. Add
`--write` to regenerate. Parent code and PC pairings are referenced by
the pinned hash of ../exits/comparison.json at 36b48dde39.

## Evidence

A separate v0 node build uses 16 codegen units with linker-plugin LTO.
The ThinLTO driver uses phi-node-folding-threshold=0 throughout. Changing
only its inlining thresholds gives these complete STT_FUNC lengths.

| General / cold | Scan | Collect | Fold | Directory |
| --- | ---: | ---: | ---: | ---: |
| default / default | 866 | 368 | 255 | 1809 |
| 300 / default | 866 | 368 | 404 | 2269 |
| 300 / 45 | 866 | 368 | 404 | 1809 |
| Target FDE | 882 | 368 | 404 | 1818 |

The last build retains both earlier unplaced parent bodies, all 63
relocation offsets, kinds and addends, decoded CFI and object LSDAs.
The scan at 0x595b1a0 calls 0x5accff0 at +0x132, which calls 0x543dab0
at +0xec. The fold calls 0x595b520 at +0xb4. The verifier follows the
same symbol names without stripping hashes. Only the parent calls
below and the call into the collector are in scope for symbol binding (three
directory calls and one scan call). Other parent references retain
the limitations of the prior packet.

| Directory call offset | Conversion | Constructor | Dispatch | Borrowed Error | Boxed Error |
| --- | --- | --- | --- | --- | --- |
| +0x2c6, +0x507 | 0x4ece230 | 0x4ece2a0 | 0x649e478 | 0x649ddd8 | 0x649e378 |
| +0x648 | 0x4ece7b0 | 0x4ece3f0 | 0x649e508 | 0x649dec8 | 0x649e3f0 |

Both six-pointer dispatch tables resolve in slot order to drop, ref,
boxed, downcast, drop_front and no_backtrace. The last function is
shared. The +8 and +16 accessors give the two 88-byte Error tables per
row. Their size/alignment pairs are 24/8 and 80/8 for the message,
1/1 and 64/8 for the parse error. The verifier checks the plain bytes,
pointer offsets and type_id edges for the parser. Other trait method
addresses are observations and remain outside this code comparison.

**Type distinction.** The 33-byte downcasts 0x4ece020 and 0x4ecdf90
compile identically before placement. Both compare 16 bytes and select
the pointer at object+56 on equality, null otherwise. The former reads
the probe String TypeId from 0x454c30. The latter reads 0x454260, also
loaded by the +56 method 0x4e62510 of the borrowed table at 0x649dec8.
Both equal the compiled ParseIntError constant
`d52514a70bbcba61a02b83dd10d30b8d` in memory order. Together with the
From symbol and the parser call this supports ParseIntError here.
The registration of a body twin under a different parser label cannot
establish that specialization. The boxed type_id method 0x4e624e0
matches in code but its 0x453f70 constant differs. The cause is open.

## Comparison and limits

19 distinct existing helper FDEs, one raw equal and 18 equal outside
64 four-byte PC32, PLT32 or GOTPCREL fields. All 1462 remaining bytes
agree. Placement uses symbol or slot VA minus field VA minus four,
giving 1718/1718 code bytes. The dispatch and trait pointers are separate
absolute object relocations checked against target RELATIVE records.
CFI rules agree across each helper and at the prior parent PC pairs.
For helpers with LSDAs the target agrees over the object table length.
The verifier rejects each single-byte perturbation, two lengths per
helper, 64 wrong destinations, both switched downcast constants and 47
redirected table slots. The short shared return is counted once.

No new byte credit or gate request. Parent extent and release landing
differences, transitive calls, method semantics, wrapper identity,
original build settings, global unwind layout and component denominator
remain open. Next test whether the boxed constant varies with the
anyhow crate identity while the parser constant stays fixed.
