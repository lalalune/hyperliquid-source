# RE-005 #3929 · Heartbeat snapshot and prefix cleanup

Serialization, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 75b4a3dfe6. Static analysis and compilation only. No gate change.

## Evidence

Can the [heartbeat wire projection](../RE-005-ser-a-heartbeat/) reproduce
the outer present payload and both error cleanups? The option reader at
0x232b210 calls 0x2702800 at 0x232b276. The full FDE spans
0x2702800..0x2702b58, exclusive. Its header points at 0x1132d04.

* At 0x2702817 the decoder calls 0x2cf04a0. The prefix decodes two
  independent options. Its first present arm calls the
  [validator stakes decoder](../RE-005-node115-serialization-greeting-maps/)
  at 0x2cf0540 and its second calls 0x232b4e0 at 0x2cf064f.
* With the prefix retained, 0x27028b1 passes callback 0x29356c0 in
  RDX to 0x232cb60 at 0x27028be. The comparison at 0x27028cc tests
  tag 18. Success reaches 0x2db0090 at 0x2702909. Each row contains
  a 20-byte key and u64. Stable sorting and swapping equal keys during
  deduplication retain the last row. The constructor selects the tree
  above 64 distinct keys, otherwise a deque.
* On vector failure, 0x2702a84 calls 0x2784440. The inline set cleanup
  reaches 0x2447f90 at 0x2702b06. The landing pad calls 0x2781da0
  at 0x2702b45. Within the prefix, the calls at 0x2cf0760 and 0x2cf0772
  use another copy at 0x2e064e0 of the optional stakes cleanup.
  Both 232-byte copies resolve all six operands to identical destinations.

## Implementation and comparison

[snapshot.rs](snapshot.rs) models the prefix, stakes, trailing map
and iterator consumers. It uses the earlier paired-map vector reader
and greeting sort support. The names and original crate boundaries
remain inferred. The [records](records.json) index unlinked compiler
sections in [bodies.bin](bodies.bin). Only the first two rows are proposed
for registration. Ends are exclusive and checked against complete FDEs.

| VA | Bytes | Equal raw | Equal outside fields | Role |
| --- | ---: | ---: | ---: | --- |
| 0x2702800 | 856 | 817 | 812/812 | snapshot |
| 0x2cf04a0 | 741 | 695 | 693/693 | option prefix |
| 0x2db0090 | 289 | 261 | 261/261 | map constructor |
| 0x2784440 | 232 | 208 | 208/208 | optional stakes drop |
| 0x2781da0 | 190 | 172 | 170/170 | prefix drop |
| 0x2318720 | 312 | 312 | 312/312 | deduplicate |

Each selected body has a unique match among same-size target FDEs. The four
support rows have existing consensus entries. No credit for them or
for any twins. The verifier checks each four-byte PC32, PLT32 and
GOTPCREL field with addend -4, its opcode, source symbol and resolved
target, including the dynamic slots and resume PLT. Eleven fields
in the snapshot and twelve in the prefix account for all differences.
Neither contains a vtable call. All six CIE and CFA comparisons and five exception
tables pass the existing unwind verifier, including its rule for
terminal zero padding. Two builds agree. Tests reject changes to
the first and last bytes of each body, all 41 operand mutations and
six unwind corruptions.

The prior [heartbeat comparison](../RE-005-ser-a-heartbeat/) left both
parent functions open. The probe import limit of 70 yields 856 bytes
for the snapshot. The compiler default yields 855. The flag describes
the experiment. The original flag and codegen partition are unknown.

The same-crate control for 0x2cf04a0..0x2cf0785 remains unmatched at 663/741
raw and 661/693 outside relocation fields. The recorded 32 differing
unmasked bytes lie within 0x2cf059d..0x2cf05d0. The target copies
the final 16 bytes first and saves r14 last. The object saves r14
first and copies the final 16 bytes last. The verifier checks the
order of all ten instructions without masking or moving them.

Compiling tag, byte and maybe as an independent options rlib with
the default import limit recovers that order. No source instructions
are rearranged by the comparator. The six RIP-relative data references
are checked against their object sections and the target bytes. Four
select the same 16-byte range at 0x451270 with endpoints zero and one.
The others select the 72-byte validator stakes name at 0x5eb108 and
the 101-byte validator set name at 0x5eb150. The prefix checks the
input budget before each byte, skips absent values, decodes present
ones and constructs error tag 5 for other values.

These two comparisons use distinct builds. In the separate-crate
build the parent is 855 bytes. In the snapshot build the prefix has
the 32-byte discrepancy above. No joint match is claimed.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5, rustc 1.95.0. Direct PIE
object build, edition 2021, opt-level 3, 16 codegen units, overflow
checks and v0 mangling. The snapshot build adds
-Cllvm-args=-import-instr-limit=70. The prefix uses an options rlib
and the compiler default import limit. The
Wave 5 allocator shim uses edition 2024 and one codegen unit. No
Cargo resolution. [Offline transcript](offline.log).

~~~sh
p=research/work-items/RE-005-node115-serialization-heartbeat-snapshot
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_heartbeat_snapshot_115
objdump -d -Mintel --start-address=0x2702800 --stop-address=0x2702b58 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2cf04a0 --stop-address=0x2cf0785 artifacts/node/115/hl-node
~~~

## Limitations

The vector and set readers, callback, tree internals, allocators,
long sort, panic and unwind runtime remain external boundaries.
Their destinations do not establish whole implementations. No
linked image or behavioral equivalence is claimed. Next test the two import decisions together in separate
codegen units and compare the set consumer at 0x232b4e0.
