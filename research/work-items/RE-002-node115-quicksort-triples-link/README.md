# RE-002 · Reverse references and helper pairs for Rust quicksort

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can separate drift callers and whole Rust helper matches place the
373 registered quicksort functions? Sixty-five have a single prediction
before comparison. Another 307 require finite search and one remains
unplaced. All IDs come from the original [collections census](../RE-002-node115-collections-monomorph-census/).

| Evidence | FDEs | Before | After | Trials |
|---|---:|---:|---:|---:|
| [Independent comparison](linked-comparison.json) | 65 | 106,122 | 109,978 | 65 |
| [Finite search](finite-comparison.json) | 307 | 479,001 | 496,029 | 9,767 |

## Direction of evidence

The [earlier drift comparison](../RE-002-node115-core-sort-link/)
used 369 quicksort functions as witnesses. This [replay](rebuild.py)
excludes all 373 quicksort FDEs from the search for witnesses and
helper definitions. It does not read earlier selected link addresses.
Here the external reference runs from the separately observed drift
function to the quicksort slot. This tests reciprocal consistency.
It does not recover a linker map independently of both sides of
each edge. No new credit is claimed for the external functions.

Each quicksort start has one RELATIVE relocation in the GOT. Scan
other .text FDEs of 400 through 16,000 bytes for four indirect calls
via each such slot. GNU objdump verifies the complete instructions and
FDE boundaries. This yields exactly one reverse reference function for
each of the 373 starts. Its address supplies the PLT32 drift call.
The same slot supplies the recursive GOTPCREL operand.

## Static data and named imports

The compiler provides a nine-byte literal with 44 complete copies.
The two 24-byte Rust Locations for quicksort.rs line 77 column 31
and line 71 column 23 have 13 copies each. Verify the source paths,
lengths, lines, columns and RELATIVE path pointers. Independently
scan unmeasured FDEs within 64 KiB for all three RIP-relative loads.
Check the order of panic_fmt and slice_index_fail calls through
revalidated sysroot slots. This gives 140 separate witnesses.
All qualifying neighbors agree on one address for each payload.
Every measured function has a witness. Named imports and the unwind
stub use the [existing resolver](../RE-002-node115-core-sort-link/).

## Pivot and small sort

The first build failed to resolve a small sort because its caller
referred to a compiler alias. Resolve every name on the actual section
and check its complete relocation geometry. Each quicksort section must
reproduce its original Rust 1.95.0 symbol, unlinked bytes and hash.

Before reading any quicksort body, reconstruct the remaining helpers at
all eligible FDEs of matching length. A median pivot has three direct
calls to its own address. For a general small sort, link any referenced
sort4_stable or sort8_stable helper first. Only complete unmasked matches
are eligible. Each quicksort caller takes the Cartesian product of
matching pivot and small-sort addresses within 2 MiB. The report
retains each candidate list and the hash of the concatenated link trials
in list order. This locality rule describes the selected build.

A singleton gives an independent prediction. Multiple pairs require
target equality to choose one address pair. The [independent archive](linked-code.bin)
and [finite archive](finite-code.bin) preserve the resulting compiler
bytes. Every field starts at zero and receives the predicted destination
minus four minus the field VA. The independent set contains 611 GOTPCREL,
195 PC32 and 195 PLT32 fields. Comparisons check the full FDE length
and digest and every byte without a mask.

## Failures and controls

Neither named helper template for node115-coll-w12-2eef110 gives a
complete placement in range. Its source digest and empty candidate
lists remain in the finite report. The earlier observation of one call
from this function does not reproduce the complete caller.

Choosing the nearest compatible helper pair failed for 261 callers.
The finite report retains the wrong hashes and differing positions.
Substituting the memcmp slot for the recursive slot invalidates every
result and changes 164 independent and 805 finite bytes. Substituting
another complete line 77 Location changes 190 and 915 respectively.
The original types, remaining call destinations and whole-node
equivalence remain open.

## Offline replay

```sh
p=research/work-items/RE-002-node115-quicksort-triples-link
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved collections builds supplied x86_64-unknown-linux-gnu/release/deps
through `--deps` and reproduced all four outputs. No captured program
ran. Rust instructions retain their [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
