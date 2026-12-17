# RE-010 #3920 · Who pays after halt admission?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9b1490441f3cebfab3a5b52007f1e4ba166f0c91.
src/node115-hip3-disabled-record/comparison/admission_gate.rs
joins the existing row and PDI projections in the offline comparison program.

## Reproduce

From the repository root with [parent](../admission-row/) offline inputs,
fresh work names, Python assertions enabled. Only local Rust executes.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-gate
for i in A B; do
  python3 -B "$q/check.py" resume-gate-$i >work/gate-$i.log || exit 1
  cmp "$q/offline.log" work/gate-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

[Offline log](offline.log) records versions, flags, source hashes, raw
instructions and results. ELF text offsets are VA minus 0x1000, table
offsets equal VA. The interpreter starts at FDE 0x2c47660..0x2c4d2e9
and follows action 3 through signed entries at 0x60a7a8 and 0x60a800.
The first 0x2c66560 result at 0x2c4790a selects the row. Selector 12
at 0x2c48305 and AL bit 0 set lead into the +0x378 niche and +0x468
state tests. Main exits with 0xf4 even with a synthetic nonzero flag.
Disabled HIP-3 yields 0x178 before any schema identity comparison.
Only mismatches across schema +0x70..+0x83 reach 0x2c48594 with
schema+0x50, the caller and selector. Success repeats lookup at
0x2c485e7, checks PDI, releases the list and reloads the schema.
The split loads starting at 0x2c48739 forward its deployer into
stack+0x2bc even for a permitted different caller. Table 0x60a848
returns to 0x2c48f3c, the [resume entry](../resume-resolve/).

## Implementation and comparison

Previously admission and PDI were entered independently. Now one
uninterrupted target path produces a 24-byte record per fixture.
It contains a little-endian error or synthetic success marker 0x1a2,
schema comparison reached, selector or zero, then the 20 forwarded
bytes on success. The oracle moves the schema header away from the
metadata array to avoid overlapping the identity. Rust uses a stable
borrowed row and reads its deployer once. The 848 parent inputs plus
1,280 single-byte caller differences exercise all 20 positions with
both permission answers. All 2,128 records agree in two builds.
64 direct and 160 delegated successes reach dispatch. Target edits
to selector, disabled branch and address displacement change 320,
1,536 and 224 records respectively. [Crate tests](tests.log) pass.

Permission is a supplied result here. Allocation, equality, copy,
free and trivial error drop use hooks. Stops are lookup failure,
admission cleanup or action dispatch before flag processing. No
dispatcher byte claim, registration or gate. Next execute both
container paths inside the offline permission oracle.
