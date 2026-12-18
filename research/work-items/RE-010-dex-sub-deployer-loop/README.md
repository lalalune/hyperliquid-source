# RE-010 #3920 · HIP-3 sub_deployers sequence loop

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. One new vendored rmp-serde
specialization. No credit for the existing wrapper or helpers.

## Observations

The 218-byte [association writer](../RE-007-node115-dex-registry-identity-batch-8/)
at 0x2d578d0 calls 0x2255a40 via rel32 field +205. That loop spans
0x2255a40..0x2255f44, FDE 0x10e5a44, CIE 0x103d604 and LSDA 0x206920.
It sums two ranges with 32-byte stride at 0x2255a64..0x2255a7d or
takes the count from iterator +64. The upper length word selects
between writing an array header at 0x2255ad7 and allocating a 128-byte
buffer at 0x2255b01. The ring arm advances by 32 and takes a value
pointer at +8. The tree arm calls 0x23896a0. The buffered pair goes
to 0x22927f0. The direct path reaches 0x2bc8a50, 0x2296e80 and
0x22997f0. The counter overflow location points to encode.rs 525:17.
The sequence ends through 0x227e2e0.

| Body | Raw equal | Outside ELF relocations |
|---|---:|---:|
| 0x2d578d0 association | 214/218 | 214/214 |
| 0x2255a40 collect_seq | 1217/1284 | 1208/1208 |
| 0x2bc8a50 key | 657/785 | 657/657 |

Both the Hip3DeployAction and StarAction probes reproduce the wrapper
and the full loop outside relocations. Following their own compiler
edges through +205 and then +797 distinguishes them. StarAction
leads to a 179-byte key writer. Hip3DeployAction leads to the 785-byte
match above. Its 16 labels and all 16 relative jump table entries
at 0x60942c agree. The setFundingClamps symbol starts at offset 144
in a merged constant section. The harness uses BTreeSet of 20-byte
users following [batch 10](../RE-007-node115-dex-registry-identity-batch-10/harness/l/src/dex.rs).
These bytes support the action selector and association layout.
The original value type and type names are inferred.

## Reproduce

Linux x86-64, Python 3, pyelftools 0.33, rustc 1.95.0 (59807616e)
and LLVM 22.1.2. Run from the repository root.

~~~sh
p=research/work-items/RE-010-dex-sub-deployer-loop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-sub-deployer-loop.log
cmp "$p/offline.log" work/dex-sub-deployer-loop.log
objdump -d -Mintel --start-address=0x2255a40 --stop-address=0x2255f44 artifacts/node/115/hl-node
~~~

[association.rs](association.rs) adapts MIT batch 8 assoc.rs and main.rs
at 9a8b13e0d1 with the early-return ring iterator. The [driver](census.py)
adapts the namedOutcomes probe, copying the batch 10 harness to a fresh
directory. The library root changes. Disposable locked rmp-serde 1.3.0
and rmp 0.8.14 copies use inline(always) on UnknownLengthCompound::from
and inline on write_marker. Original attributes are unknown. Cargo
builds offline in release mode with five jobs, overflow checks, ThinLTO,
24 library units, v0 mangling, saved objects, import limit 100 and
a remapped rmp-serde path. Neither captured nor built executables run.

## Verification and limits

Replay compares the [unplaced code](bodies.bin), [records](census.json)
and [log](offline.log). LLVM private suffixes are canonicalized only
in the report. The parent and loop use 20 four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. Placement uses observed targets.
The driver checks four RELATIVE slots, the resume import, CFI, LSDA,
entry corruption, every single field omission and each displacement
mutation. Mutated displacements survive masking and fail placement.
No vtable references observed.

Five immediate helpers qualify in the same build. Tuple end 0x22997f0
measures 504 vs 489 and tree next 0x23896a0 measures 502 vs 534.
Replay also checks existing RE-002 archives for these two bodies.
[Tuple end](../RE-002-node115-thinlto-external-slots-link/) has 477
equal bytes with four remaining fields. [Tree next](../RE-002-node115-wave20-mono-link/)
matches all 534 linked bytes. Transitive calls, independent link layout,
runtime allocation and full identity remain unresolved. The 1,651-byte
loops at 0x52df900 and 0x5274280 are outside this comparison.
