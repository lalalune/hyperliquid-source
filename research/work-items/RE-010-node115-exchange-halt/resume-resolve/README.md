# RE-010 #3920 · Which row does a resolved coin resume?

DEX registry on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 7be35646811f40d7be2f2098af5ec50cbacbc84d. The
[prior caller](../resume-dispatch/) required an asset number. The Rust
comparison now accepts an owned coin and resolves it before calling the
same stake, removal and output paths. See
src/node115-hip3-disabled-record/comparison/resume_resolve.rs.

## Reproduce

At repository root with fresh work paths. No dependencies added. Tool
versions, Rust flags and hashes in [offline.log](offline.log). Only
independently built Rust executes. Static interpretation reads ELF data.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-resolve
for i in A B; do
  python3 -B "$q/check.py" resume-lookup-$i >work/lookup-$i.log &&
    cmp "$q/offline.log" work/lookup-$i.log || exit 1
  for f in body.json compiler.hex; do cmp "$q/$f" "work/resume-lookup-$i/$f" || exit 1; done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Arm 3 from table VA 0x60a848 enters 0x2c48f3c. Flag zero and a synthetic
owned name enter 0x2c4faf0 via 0x2c48f6e. The interpreter follows the
colon scanner at 0x43cd290 and two RELATIVE slots to the actual row
and metadata scans at 0x446af70 and 0x421a8b0. FDEs, relocation records
and visited instruction bytes are logged. The Main row has a decoy
schema name. With coin a:X, row one matches and the first of two equal
entries has index one. PDI zero there produces asset 1, reselecting
Main and bypassing a disabled byte. PDI one produces 10001 and checks
row one. This synthetic inconsistency tests the two different indexing
operations. Its reachability through admission is unknown.

The test tracks input deallocation via 0x64df4a0 on both outcomes,
including nonempty capacity for empty input. Missing metadata returns
0x68 with its own name buffer, or pointer 1 for zero length. Allocation,
copy, equality and free are hooks with synthetic memory. The previous
stake answer, error drop, presence bit and completed Once boundaries
remain. Rust uses owned strings. The differential compares the outer
tag, live nested tag, stake invocation, 24 key memberships and optional
owned name bytes. It excludes pointers, inactive bytes, allocator traces
on the Rust side and unwinding. The error string is returned separately
from the tag in this comparison API.

## Results and limits

Two builds agree on 832 cases including 100/101/102 UTF-8 bytes,
empty and repeated delimiters, case differences and duplicate entries.
216 successes, 192 coin misses, 128 DEX misses, 128 long names,
96 stake refusals and 72 disabled returns. Four mutations change the
length limit, Main skip, asset multiplier or output offset. Each has
a witness. See [body.json](body.json) and [pure compiler hex](compiler.hex)
for the negative resolver comparison. Its slice and typed error ABI
compiles to 691 bytes versus 467. No alignment, masks or placement,
new registration or gate. No assertion about invalid row panic details,
overflow behavior beyond the checked branches, authorization, halt or
the entire dispatcher. Next isolate the resolver behind the actual
exchange owner and separate row and asset call boundaries.
