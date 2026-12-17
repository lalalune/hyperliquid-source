# RE-004 #3908 · Relative spot prices with a live Rust divisor

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base e7bd41e624de18fa1d0210dfc0770d030b7d92d0. MIT Rust.
Observed call edges and bytes. Inferred field and flag semantics.

## Reproduce

From repository root, work/ present, Python with Capstone and rustc 1.95.0

```sh
Q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/relative-spot-native
python3 -B "$Q/join.py" >work/relative3908.log
cmp work/relative3908.log "$Q/offline.log"
(cd "$Q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: two identical standalone builds. 33,732 cases tested
independently through each caller, 67,400 values and 64 caught panics.
Runtime logs: offline.log includes toolchain, options, hashes, full
target/object/executable bodies, all caller operands and controls.
Only locally compiled Rust ran. No captured code used in the build.
Proof of change: ../relative-operands matched objects with a black-box
divisor. join.py uses the two existing relative arithmetic functions
from ../harness/l1/src/px_diff.rs and substitutes the actual metadata
reference and ../spot-divisor-native/spot.rs. The driver preserves
the nonzero contract because overrides are positive, every successful
decimal power and ladder value is positive and overflow retains the
ladder. The only inputs are owned empty and singleton fixtures.

Both complete caller FDEs [0x2891cb0,0x2891df6) and
[0x5a00fc0,0x5a01101) matched after placing ten compiler relocations
each. Raw differences 38 and 37 bytes respectively. The rel32 operand
at +0xe4 targets local 0x16680 for both, corresponding to ELF VAs
0x2892150 and 0x5a01310. The linked divisor calls through 0x59378 to
tick at 0x170d0. See the sibling packet for its target binding and
the two unmatched divisor extents. Tick still matches after placement.

Eight constant references in each caller resolve to equal data and
both round slots resolve to the compiled round symbol. Its complete
113-byte body differs from [0x63efe40,0x63efeb1) at two RIP operands.
The local 16-byte literals match 0x4559c0 and 0x450e60. Replacing only
those displacements with the verified target placements gives equality.
No masks elsewhere. Each of 22 operand and eight distinct data changes
failed revalidation in memory. The tick edge has its own control.

## Results and limitations

The oracle rounds exact binary64 ratios away from zero at ties, applies
the earlier instruction-derived tick and decimal models, and advances
one unit for the set flag even on alignment. It covers nonfinite inputs,
threshold neighbors, large integer conversion, product saturation, absent
tokens, override bypass and pair errors. Panic locations stand in for
panic kinds. No panic payload or full unwind comparison.

Two relocation-only caller matches, no additional registrations.
Keep existing caller and dependency credit once. This does not close
the divisor mismatch, multirow pricing path or any gate. Next compare
the upper price thresholds and overflow tail of the 659-byte Rust
divisor against both 672-byte targets.
