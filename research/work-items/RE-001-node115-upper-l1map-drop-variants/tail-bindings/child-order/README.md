# RE-001 · Instruction order in eleven node #115 tree drops

Foundation, rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [tail study](../offline.log) maps sixteen wrappers to eleven distinct
BTreeMap drops. The layout choices in [layouts.tsv](layouts.tsv) come from
the wrapper relocation symbols in #11313. This packet keeps that exact probe
source so both builds can run from this checkout. The original types and
build flags remain unknown. The two builds do not establish a single build
matching both levels.

## Controlled comparison

Run from the checkout root with rustc 1.95.0, the x86_64-unknown-linux-gnu
standard library, Python and Capstone 5.0.7. The verifier compiles objects
only and never executes node code.

```sh
make fde-index
p=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/child-order
python3 "$p/verify.py" > work/tree-order.log
cmp "$p/offline.log" work/tree-order.log
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Only the codegen unit count changes under ThinLTO. For each identical
symbol, the decoder checks complete instruction bytes across the two
objects. Three adjacent pairs reverse order going from one unit to two.

| Decimal offset | First instruction with one unit | First instruction with two units |
| --- | --- | --- |
| 67 | `mov eax, 0` | `mov rdi, rbx` |
| 270 | `xor r13d, r13d` | `xor eax, eax` |
| 500 (484 at 0x2473980) | `mov eax, 0` | `mov rdi, rbx` |

The moves write separate registers and preserve flags. Both zero idioms
clear separate destinations and set the same defined arithmetic flags.
These swaps explain 18 differing bytes per function. No instruction
reordering is applied by the verifier. Outside the 66 four-byte relocation
fields the compiler match rises from 8,833 to 9,031 of 9,031 bytes.
This is an observed code generation effect. The responsible LLVM pass
has not been isolated.

## Placement and limits

The allocator and unwrap_failed anchors from the parent study each have
one relative GOT slot. The object Location pointer leads to the compiler
path for navigate.rs line 600 column 48. Sixteen release copies match the
full payload. Following the [address order study](../../../RE-002-node115-location-order-link/),
the verifier excludes the entire cohort span and looks for complete FDE
suffixes containing the Location load, unwrap call and two UD2s. The
nearest qualifying FDEs at 0x246e040 and 0x2477e30 both use 0x642fba8.
Disagreement fails the check. The prior study already disclosed the
answer, so this corroborates placement with disjoint references. It
cannot establish the original linker layout independently of the release.

Each field uses S + A - P. The [log](offline.log) gives the exact offsets
and hashes. All 9,295 placed bytes match without masks. An opcode mutation
fails the object comparison. Mutating each placed field survives masking
but fails full equality.

The three IDs ending in 246e590, 2470e10 and 2474870 compare
against the previous sysroot candidates. Their only changed fields
are four bytes each at offsets 835, 835 and 831. The two-unit compiler
sections also reproduce the archived unlinked SHA-256 values at records
239, 244 and 253 of the sysroot imports comparison.

## Credit correction

PR #11320 initially registered these three predictions as exact bodies.
This filled twelve bytes from release addresses. Per the
[placed-credit review](../../../RE-001-node115-placed-credit-revert/README.md),
those bytes do not qualify for new raw credit. The three previous rows
remain active with one unresolved Location field apiece. Their five
older placements each are unchanged. The eight other registrations
are outside this correction.

The archived `placed.bin` and [log](offline.log) preserve the predictions.
The historical three bodies match 2,531 of 2,543 bytes, the compiler
outputs alone match 2,471 and using the predicted fields yields 2,543.
Only the first count belongs to the restored rows. The verifier reads
the pinned historical records directly, so replay no longer requires
a particular live registry state. Its optional `--emit` writes only
`placed.bin`.
