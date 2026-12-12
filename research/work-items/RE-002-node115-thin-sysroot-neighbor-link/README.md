# RE-002 · ThinLTO sysroot switch tables and adjacent constants

The [raw report](linked-comparison.json) verifies 37,921 bytes in 32
complete FDEs on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All placements were derived before comparing any measured caller at
replay. There are no finite trials or Wave 20 upgrades.

| Existing ThinLTO census | FDEs | Raw equal before | Raw equal after |
|---|---:|---:|---:|
| rust-std | 28 | 34,759 | 35,869 |
| rust-core | 4 | 1,996 | 2,052 |

## Method and controls

Start with the [earlier exclusions](../RE-002-node115-sysroot-thin-link/linked-comparison.json)
outside the demangler. Check the 58 original FDE extents, their
zero-field body hashes and the relocation geometry using the release
objects of the Rust 1.95.0 collections harness at
`1be086991fa0c2cfed7c72961074473ba3140f56`. The six compiler object
hashes appear in the report. This leaves 26 unresolved or held out.

The compiler's seven read-only switch sections specify 739 signed
PC32 entries. Each references a basic block in its own caller.
A first pass assumed each section used a single base, which failed
on a negative offset in 0x5c77d50. The compiler emits 39 separate
table bases in these sections. Derive them from the source RIP
addends and check that every branch offset falls inside its FDE.
For section base B, function address V and source field at offset P
with addend A, each word must equal `V + A - (B + P)`. Scan aligned
.rodata locations and require a unique whole-section solution.
This gives 0x7dff78, 0x947468, 0x947c88, 0x947ed0, 0x94807c,
0x9481d4 and 0x948648. The section starts independently predict
all corresponding caller operands. Table bytes receive no code credit.

For short or repeated data, check packed constants against .rodata
or sum aligned compiler section sizes from a separate reference in
the same anonymous symbol family. For example, the nine-byte miniz
assertion occurs 44 times. Combining it with its preceding 60-byte
distance table yields a unique match. Panic locations must also
match available original source path, line and column candidates.
Across all references, 14 use neighboring data, seven use switches,
36 use a matching external caller, one uses a prior full-body match
and 153 use imports, anchors or ordinary data. The 49 disjoint sites
in 26 functions include data anchors. Verify their raw hashes and
geometry, require agreement and preserve their offsets and symbols.
Measured functions never act as witnesses. Internal calls use
only section assignments.

At 0x16891d0 the name-based address 0x5ca9340 changes eight bytes.
The direct reference is to a 406-byte section in the same compiler
object. Its exact unlinked digest and field shape identify the
[previously linked](../RE-002-node115-sysroot-shared-bindings-link/linked-comparison.json)
0x1688ef0 body. Recheck all of those bytes before using its address.
This demonstrates a shared implementation, without assigning a unique
Rust type to identical machine code.

[Rebuild](rebuild.py) places all 122 PC32, 91 PLT32 and 135 GOTPCREL
fields in the compiler templates. Compare the [entire result](linked-code.bin)
without masking. Changing each binding independently by eight bytes
rejected all 211 corruptions, with 358 differing bytes in aggregate.
A separate archive audit verified all 32 original lengths and hashes,
then recovered every source digest by clearing only the listed fields.
This evidence covers these FDEs. Other dependencies, full data layout,
and whole ELF equivalence remain unresolved. The node was never run.

## Replay

```sh
p=research/work-items/RE-002-node115-thin-sysroot-neighbor-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_negative_control_byte_mutation_breaks_qualification tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_own_crate_and_license_gates -v
```

Use `--deps` for a saved collections release/deps directory. Python
3.14.10 and rustc 1.95.0 reproduced both output files byte for byte
from two independent build directories. Both focused tests passed.
