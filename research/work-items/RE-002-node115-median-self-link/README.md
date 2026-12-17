# RE-002 · Rust median recursion and one deferred quicksort caller

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [independent comparison](linked-comparison.json) predicts 16
previously unplaced [median3_rec functions](input-ids.txt). All
[3,681 bytes](linked-code.bin) match, up from 3,430 before linking.
The [separate search](finite-comparison.json) addresses one additional
quicksort caller with [1,719 bytes](finite-code.bin) matching, up
from 1,648. All 17 IDs precede Wave 20.

## Recursive pivots

Recheck each unlinked Rust 1.95.0 section, symbol and relocation list
in its original ThinLTO build. Each pivot makes three PLT32 calls to
itself. Bind all three by the FDE start. Fourteen GOTPCREL operands
across the cohort use the named memcmp slot. The first input pass
expected three fields per archived record. Using the actual four
fields, including the explicit compiler name, restored the comparison.

One pivot at 0x5cd1d00 has three additional direct calls to a local
comparator. Its compiler body refers to the Rust lowercase function,
memcmp, jemalloc sized deallocation and the unwind stub. Verify the
separate sysroot anchor, allocation helper and dynamic bindings.
Four complete comparator FDEs match all 195 bytes after placement.
The initial search therefore needed four trials. The final replay
uses an independent order constraint. In the compiler object section
29 holds the pivot, 30 its RELA entries and 31 the comparator aligned
to 16 bytes. The first aligned address after the 233-byte pivot is
0x5cd1df0. This must be a complete matched comparator before reading
the pivot's target bytes. Substituting another complete comparator
changes nine bytes. Moving each recursive destination by one byte
breaks all 16 callers and changes 48 positions overall.

## Deferred caller at 0x2eef110

The [earlier quicksort study](../RE-002-node115-quicksort-triples-link/)
found no compatible address for either named helper in the original
specialization. Preserve both empty lists. The [new replay](rebuild.py)
checks the original source and its fields again, independently scans
for a drift FDE making four calls through the caller's RELATIVE slot,
and requires agreement among ten separate panic data witnesses.
All original references except the pivot and small sort are then fixed.

Broaden only the candidate addresses for the two unresolved symbols.
Use complete matching functions within 2 MiB of the caller from the
[core sort](../RE-002-node115-core-sort-link/),
[reverse reference](../RE-002-node115-sort-reverse-link/) and
[sort census](../RE-002-node115-sort-census-link/) packets, plus the
new independent pivots above. Every earlier helper must still match its
recorded digest, linked archive and full target FDE. Eight pivot and
seven small-sort addresses give 56 pairs. All 56 predicted hashes are
retained. One pair matches after direct binding to the pivot at
0x2ed0210 and the small sort at 0x2eda660. A different pair changes
six bytes.

This is a finite cross-build result. Target equality selects the
pair and the concrete type identity remains unknown. No new helper
credit is taken for earlier matches. Both comparisons apply each
predicted four-byte binding to an original zero operand using addend
minus four and subtraction of the field VA. Full target FDE extents
and hashes are checked with zero mask. Other dependency windows,
original link layout and whole-node equivalence remain unresolved.

## Offline replay

```sh
p=research/work-items/RE-002-node115-median-self-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved collections builds provided x86_64-unknown-linux-gnu/release/deps
through `--collection-deps`. The second preferred matching objects via
`--overlay work/target/w20-unattributed-a` and supplied
`--cc work/ubuntu-gcc13/bin/gcc` for the wrapper. Reports and archives
were identical. No captured program ran. The Rust sections retain
their [copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
