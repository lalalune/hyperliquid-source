# RE-002 · Disambiguating Rust source Locations by address order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Independent replay](rebuild.py) now predicts all 108 ambiguous references
in 66 complete previously searched FDEs. All **53,569 instruction bytes**
match without masks. These results replace prior finite classifications.
They add zero new ranges or bytes to the union.

| Original records | FDEs | Equal before | Equal after |
|---|---:|---:|---:|
| [Earlier IDs](earlier-ids.txt) from [ThinLTO and vendor](../RE-002-node115-thinlto-import-link/) | 54 | 43,305 | 44,676 |
| [Wave 20 IDs](wave20-ids.txt) from [iterator replay](../RE-002-node115-wave20-mono-link/) | 12 | 8,661 | 8,893 |

## Question and boundary

Rust 1.95.0 emits multiple indistinguishable copies of some 24-byte
Location objects. Can a replay choose their addresses without reading
the associated call operands? The two ID lists select all previous
finite records of these two packets that reference unwrap_failed.
The replay uses the original source archives and compiler objects.
It does not read the old selected bindings, trial results or linked
caller bytes. The original searches are preserved.

The [comparison](linked-comparison.json) includes 63 rust-alloc and
three rust-std callers. Every source section must match the original
unlinked bytes and relocation geometry. The resolver compares complete
source paths, lengths, lines, columns and the RELATIVE pointer in each
Location. Seven distinct payloads have 104 possible data addresses.
There are 304 GOTPCREL and six PLT32 operands with unique import or
sysroot bindings. The 108 remaining operands are PC32. Each starts at
zero and receives its predicted destination minus four minus the field
VA before the final unmasked comparison.

## Disjoint references

The witness pass excludes all 66 complete test FDEs and checks that
FDEs do not overlap. It finds RIP-relative loads into RDI immediately
followed by indirect calls through the unique revalidated unwrap_failed
slot. The [batch decoder](../RE-002-node115-driftsort-main-placement/)
uses GNU objdump and requires exact bytes and instruction and FDE
boundaries. There are 2,461 qualifying loads in 1,270 separate FDEs.
Each witness extent, hash, instruction VA and data destination is
retained. None receives new byte credit. The only input from a test
caller at this stage is its address and the possible payloads determined
from its Rust object.

A 64 KiB neighborhood heuristic gives 41 correct predictions and leaves
24 incomplete. It also predicts the wrong pair at 0x5c67fe0. The
report retains the failed digest and four differing offsets. A replay
schema mismatch was corrected by reading the older census's boolean
raw-equality field and the Wave 20 hash on the window record.

## Ordered assignment

For each payload, order the distinct data addresses, then sort the
witnesses and withheld callers by code VA. Repeated loads in one
witness must agree. The observed witness ranks are nondecreasing.
The hypothesis for this build is that each data copy serves one
nonempty consecutive run of code addresses. A transition either keeps
the previous rank or takes the next rank. The first and final sites
must use the first and last ranks. Known destinations constrain the
witnesses. Withheld sites have no such constraints.

For each rank assignment the cost is the sum of the run spans in
bytes. Dynamic programming computes the minimum span up to each site
and from each site to the end. A site is predictable only when all
globally optimal assignments agree on one rank. With zero transition
costs the ordering alone determines 62 fields and 38 whole functions.
Minimizing total span determines the rest. The report stores both
sets of ranks. [Small exhaustive checks](test_solver.py) test every
way to hide anchors in six-site partitions with two to four ranks,
including ties and a contradictory order.

These hypotheses were developed on this artifact and are specific to
its layout. A prediction is independent of the measured operands.
No out-of-sample build result is claimed. Substituting another valid
copy of the first ambiguous payload breaks every comparison, changing
193 bytes overall. The [linked sections](linked-code.bin) have the
same digests as both the original target FDEs and the earlier finite
results. Concrete application types, other dependencies and whole-node
equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-location-order-link
python3 -B "$packet/rebuild.py" --objects work/target
python3 -B "$packet/test_solver.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The replay uses the [previously identified compiler object directories](../RE-002-node115-thinlto-import-link/)
and the Wave 20 cg1 and cg2 builds in work/target/w20-sysroot-mono/verify.
A second replay with w20-sysroot-mono-verify and GCC 13.3.0 in place of
GCC 16.2.1 for the wrapper reproduced the report and archive.
No captured program ran. Rust sections retain the
[copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
