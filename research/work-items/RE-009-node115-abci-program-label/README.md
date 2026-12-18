# RE-009 #3923 · Which program label does the block worker load?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7829635500. Independent MIT comparison. Static ELF VAs.

## Observations

Within [0x22ed900, 0x22ee14d) the guard load at 0x22edebf reads
0x64f01a8. A nonzero guard goes to 0x22ee033, which takes the address
of 0x64f0190. The guard call via 0x64df9f0 resolves to 0x5c87d50.
Its normal return jumps to 0x22edecd, also reached on the fast path.
Both load 16 bytes at cell +8. The worker LSDA routes an unwind from
0x22ee068 to 0x22ee073. A RELATIVE relocation at cell +0 selects
0x15689d0. The [archive path](../RE-009-node115-maintenance-argument-cache/README.md)
uses this same cell. Assign the callback once to node-runtime.

The [earlier startup probe](../RE-001-node115-utils-two-word-fastpath/startup-initializer/README.md)
identified the nine call roles and paired control flow. Its 331-byte
output differed after placement. Here the new probe builds the leaf
conversion in a separate inline function. It calls current_exe, walks
back to a Normal component (tag 9), and tests the low byte of the
UTF-8 result at 0x1568a7d. Only a valid component reaches the copy.
A failed executable query drops its error. Missing and invalid names
produce the empty string, as does zero length. The pointer and length
loaded by the worker are consistent with a shared executable basename.
This does not determine the actual filesystem path or invocation name.

## Implementation and comparison

[probe.rs](probe.rs) uses the allocator model from
[round-outcome-map](../RE-009-node115-abci-round-outcome-map/probe/alloc.rs) with prefixed
allocation and sized-free symbols. The address roots retain the
callback and out-of-line I/O destructor. Only the callback is counted.
Two independent rustc 1.95.0 builds produce the same complete STT_FUNC.
Among 70 equal-length FDEs only [0x15689d0, 0x1568b1b) qualifies.
One selected, zero raw-equal, one relocation-qualified, zero unmatched.
293/331 bytes agree raw, 291/291 outside eight GOTPCREL and two PLT32
fields. Each field spans four bytes with addend -4. Resolving them
gives 331/331. Both normal and exceptional free calls use 0x64df4a0.
The verifier checks the RELATIVE slots and dynamic memcpy and
_Unwind_Resume imports including the PLT jump.

FDE 0x10518c4 matches the object CFI with four trailing zero padding
bytes removed. The two records have different lengths, CIE references,
PC and LSDA pointers. CIE bytes agree outside the personality pointer.
The 20 bytes at 0x17a934 match the object's exception table, including
the protected range [+127,+251) with cleanup at +301. The personality,
transitive helper bodies, lazy dispatch implementation, complete worker
and whole ELF remain outside this comparison. No gate change.

## Reproduction and controls

Change types: non-ui

Proof of change: [compiled.json](compiled.json) records the target bytes,
object relocation offsets, call destinations, caller instructions and
unwind records. [body.bin](body.bin) is unplaced compiler output.
Runtime logs: [offline.log](offline.log) records the compiler command,
versions and metrics. No target or generated binary executed.

Test results: Flipping one bit at each byte rejects all 331 mutations,
including relocation destinations. Replacing map_or_else with map
followed by unwrap_or_default retains the size and ten fields but
misses offsets 173, 176 and 177 at the UTF-8 test. No branch rewriting
or register normalization. From the checkout root run

~~~sh
D=research/work-items/RE-009-node115-abci-program-label
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/program-label.log
cmp "$D/offline.log" work/program-label.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
~~~
