# RE-002 · Shared Rust sysroot bindings

The Linux x86-64 node #115 target is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Independent comparisons](linked-comparison.json) predict all 24,129
bytes of 49 complete FDEs. [Finite trials](finite-comparison.json)
recover 1,130 additional bytes across two other callers. No original
negative or witness record has been edited.

| Input | FDEs | Raw equal before | After | Comparison |
|---|---:|---:|---:|---|
| Standard library | 45 | 22,634 | 23,779 | one prediction each |
| Wave 20 B | 4 | 304 | 350 | one prediction each |
| Standard library | 2 | 1,038 | 1,130 | eight total alternatives |

## Source and partition

Start from the 140 deferred IDs in the
[sysroot call report](../RE-002-node115-sysroot-call-link/linked-comparison.json)
based on `1be086991fa0c2cfed7c72961074473ba3140f56`. Verify the
published Rust 1.95.0 rlib hashes, complete source section bytes,
relocation records and FDE extents. Four additional Wave 20 B
windows from `89c90ff4a905403e50b34e2b739516c263c65c4d` have
identical source sections and geometry in the same published libstd
object. They contain two gimli Unit and two MutexGuard drops.

For 55 of the original callers each missing binding occurs in at
least one other deferred caller. Keep eight aside so the remaining
47 can be tested without using their own fields as evidence.
The holdouts include both previous
[integer formatter witnesses](../RE-002-node115-wave20-num-fmt-link/).
The report retains the 93 deferred addresses and hashes the 35
disjoint FDEs used as symbol or order evidence. The final measured
set of 51 FDEs is disjoint from those witnesses and the 28 external
anchor symbols. Internal references including self-recursion use
the original symbol-to-FDE assignments without reading measured
operands. Each measured target gets its own complete comparison.

## Placement

[Replay](rebuild.py) freezes the original candidate sets before
comparison. It checks the witnesses against their original object
sections outside compiler relocation fields. For a shared symbol
use its address from a disjoint witness only when all observed
references agree. Keep the kind, member, section name, symbol
offset and size for local references. Require the same named
reference and kind for cross-member symbols. GOT entries must be
aligned within .got. The GLOBAL_PANIC_COUNT and is_zero_slow_path
references come from separate witnesses at 0x5c7ff00 and 0x5c80b30.

There are 269 distinct bindings across the independent rows.
Unique import, source anchor and payload choices account for 158,
shared-symbol observations for 88, and local section order for
22. For these last 22, group anonymous local sections by compiler
member, segment and anonymous name prefix. Choose the first matching
payload following the closest lower ordinal, also requiring it to
precede the next observed ordinal where available. One additional
literal has two byte-identical placements, with only one starting
at a NUL-delimited string boundary. These layout rules are empirical
for this artifact. Apply each original addend at its signed
four-byte field, starting from zero in the independently obtained
section. Compare all bytes, without masks.

## Failed predictions, finite comparisons and limits

The formatter at 0x168a430 initially differed at offsets 17 and 18.
The primary UpperHex symbol and three identical-source aliases in
the original census share one unlinked section shape. The two digit
tables differ. Check each compiled alias and require identical
remaining relocations. The lowercase alternative alone matches the
caller. This identifies the table while leaving the signed and
unsigned variants indistinguishable. The other finite caller,
0x1682ee0, has six copies of a powers-of-ten table. Only one
complete trial matches. Both results stay outside the independent
count. The original prediction, differing offsets, candidates and
alias evidence remain in the finite report.

Moving each distinct reference by eight bytes caused 269 failed
comparisons with 361 changed bytes in the independent group and 19
with 25 changed bytes in the finite group. Reports specify IDs,
offsets, lengths and digests for [linked](linked-code.bin) and
[finite](finite-code.bin) output. No node execution, extra helper
credit, exact type identification or dependency-wide result is
claimed. Rust's original copyright and licenses remain applicable.

## Offline replay

```sh
p=research/work-items/RE-002-node115-sysroot-shared-bindings-link
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_negative_control_byte_mutation_breaks_qualification tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_own_crate_and_license_gates -v
```

Pass `--evidence-root` to use a separate Wave 20 work-items directory.
Two replays in Python 3.14.10, including one with PYTHONHASHSEED=43,
produced identical archives and reports. A separate check recovered
all 51 original compiler digests by clearing only the recorded
operands in the generated archives and verified every bound value.
