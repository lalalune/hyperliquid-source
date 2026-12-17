# RE-004 #3908 · Spot divisor branch partitions

Assets, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 32a7970cd534a6bfa19490487571075275f2f987. MIT. Static analysis
and independent Rust execution only.

## Reproduce

From root with work/ present and the versions printed in offline.log

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff/divisor-partitions
python3 -B "$P/prove.py" >work/part3908.log
cmp work/part3908.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: two identical rustc 1.95 builds via ../spot-divisor-native,
8,192 compiled returns, six compiler and eight per-target mutation rejections.
Runtime logs: offline.log includes both full FDE byte strings, compiler
flags, object relocations, compiler-only section hex and JSON result lines.
Proof of change: the earlier 659 vs 672 measurements left the differing
branches unresolved. For ELF VAs [0x2892150,0x28923f0) and
[0x5a01310,0x5a015b0) the complete price selection from +0x1f ends
at +0x175 versus +0x16e in Rust. prove.py checks every instruction in
these blocks and the exits. Unsigned shifted comparisons have exclusive
limit immediate times two to the shift. Inclusive upper comparisons add
one to the limit. The shared increment at +0x172 restores the last six
values. This yields identical contiguous intervals including zero and
u64::MAX. The incoming calls and tick slot are checked by check.py.

## Implementation and comparison

After valid token loads and nonnegative byte subtraction, the first
105 bytes at +0x1ca (+0x1c5 Rust) are identical through the bit-16
test. Use the RE-001 spot_scale_select_1310_115 low-bit product model
for this common block. The remaining instructions are checked through
+0x276 (+0x269 Rust). MUL sets overflow when the product exceeds u64.
#115 saves that bit and first rejects exponents with higher bits.
Rust branches immediately on overflow. Of 128 exponents with bit 16
set, 84 have both failures. Both exits restore the ladder. Only 16–19
reach the minimum via this product. The route histograms are static
deductions from these guards. All 16 × 256 results agree for each
body and both endpoints of every cell pass through the executable.

## Results and limitations

Two extent mismatches remain. No masks, aligned credit, new matched
registrations or gate. JSON source offsets refer to .text.spot in
run.o. Controller can retain these as unequal extents only. This
argument covers arithmetic on misses, conditional on the existing
metadata projection. It excludes panic payloads, token load scheduling,
and equivalence of arbitrary allocations. Next exercise multirow
overrides and probe failures through both callers.
