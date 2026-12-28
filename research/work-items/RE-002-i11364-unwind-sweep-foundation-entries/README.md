# RE-001 #3906 and RE-002 #11364 | How does a map lookup reach its consumer?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d5b28cb1fa602d2994d9191b6c453c38ae094622. Static ELF reads and
offline Rust fixtures only. This packet adds twelve exact unwind verdicts
for existing Foundation code matches.

## Caller evidence

[Fourteen direct call pairs](handoffs.json) reload the same buffer address
into RDI for the consumer. Each pair uses an unchanged stack offset or a
callee-saved register. The checker decodes from each caller's FDE start.
Ten pairs share a nonzero cleanup destination within the pair. The task
pair has a zero landing offset. Three callers have no LSDA. In particular,
the two flag pairs in 0x446c200 use different cleanup offsets, 20752 and
20684, even though they invoke the same functions.

| Rust layout model | Lookup VA | Consumer VA | Pairs |
| --- | --- | --- | ---: |
| [Subdeployer](../RE-001-node115-l1map-subdeployer-entry/) | 0x3cc80a0 | 0x3f195e0 | 3 |
| [Oracle duration](../RE-001-node115-l1map-oracle-entries/) | 0x3cc83c0 | 0x3f15c10 | 3 |
| [Oracle reference](../RE-001-node115-l1map-oracle-entries/) | 0x3cd31a0 | 0x3f189f0 | 1 |
| [Withdrawal time](../RE-001-node115-l1map-vector-entries/) | 0x3ccfa20 | 0x3f16920 | 1 |
| [Flag](../RE-001-node115-l1map-vector-entries/) | 0x3cd5c20 | 0x3f18f90 | 2 |
| [Sampler](../RE-001-node115-l1map-sampler/) | 0x4dcca20 | 0x4da64e0 | 1 |
| [Task](../RE-001-node115-l1map-formatted-entries/) | 0x4dca370 | 0x4da5d60 | 1 |
| [Writer](../RE-001-node115-l1map-formatted-entries/) | 0x4dcb0d0 | 0x4da6ab0 | 2 |

At 0x366f7e0 and 0x366f7eb, R12 carries the entry buffer. The producer
writes 2 at +0x16a and 3 at +0x316. The [consumer](../RE-001-node115-foundation-l1map-entry-wave2/)
tests the first byte against 3. The equal path skips construction and uses
a 56-byte stride on the non-null branch. The unequal path calls
[0x36738e0](../RE-001-node115-bucket-window-identity/) with ESI set to 3.
It then tests tag 2 to select insertion via 0x454bf20 or 0x3709690.
Together these support occupied, vacant ring and vacant tree interpretations.
The constructor argument and the occupied tag come from separate instructions.

## Cleanup evidence

The [spot](../RE-001-node115-l1map-spot-retain/) and
[leverage](../RE-001-node115-l1map-leverage-retain/) retain functions at
0x3ce9c80 and 0x3cea900 have protected iterator calls at +0x186 and +0x356.
They use 0x3905a40 and 0x390eca0 respectively. Both have landing offsets
+0x38a and +0x388. The latter jumps to +0x38a for spot and +0x38d for
leverage. Each path writes two 16-byte halves back through RBX and resumes
unwinding at 0x63f0a50. This supports restoration of the map during cleanup.

## Comparison and limits

[Results](results.tsv) cover six lookups, four consumers and two retain
functions. [Compiler records](records.json) contain the object bytes,
symbols, fields, addends and decoded frames. The comparison uses all six
unwind fields, including padding in the call frame program. It checks
130 instruction operands against [prior destinations](../RE-001-node115-agy-foundation-relocation-fields/)
and writes the signed PC-relative offsets into a temporary copy. All
10,031 bytes then match with no masks. The controls built with 16 codegen
units for spot, leverage and sampler lookup each have four additional
zero bytes in the call frame program. Eight units reproduce the target
without trimming. This does not establish the original build settings.

The builds reuse the Rust models linked above. The temporary oracle source
applies the previous vacant binding only inside `entry`. The leverage fixture
includes the local `perp_meta.rs` module required by the current asset model.
No imported files change. The labels describe layout and observed use.
Nominal types, complete caller coverage, data and helper identity remain
open. In particular the Display pointer at 0x4da5d60 + 98 resolves to a
19-byte function at 0x5616320. Its body has no verdict here.

## Reproduce from the repository root

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-entries
out=$(mktemp -d)
python3 -B "$p/build.py" "$out/fresh"
python3 -B "$p/replay.py" --objects "$out/fresh"
python3 -B "$p/replay.py"
PYTHONPATH=tests:tools python3 -B -m unittest -v tests/test_foundation_entry_frames_115.py tests/test_unwind_registry_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes Rust boundary checks and corruption
controls. Only local directory prefixes are abbreviated.
