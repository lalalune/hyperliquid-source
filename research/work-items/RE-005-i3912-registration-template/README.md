# RE-005 #3912 · registerTemplate MessagePack payload

Action-wire, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98d620e7ae. Static comparison only. Do the standalone role's
two side names and the template's name pair explain the two Template
writers listed as [leads](../RE-010-node115-action-wire-owned-inventory/candidates.tsv)?

## Evidence

At 0x290203b, a 16-byte load from 0x450f90 supplies `registerTemplate`.
At 0x2902057 the operation writer 0x2901c80..0x2902a59 calls
0x2901520..0x2901bea. In the other copy, 0x2902a60..0x29032c2,
the lea at 0x2902d5e addresses the same key. The call at 0x2902d89
enters 0x2900d90..0x290118f. Two more calls at 0x2907c54 and
0x2907b21 also enter the long and short copies, respectively.

The checker uses the OutcomeDeployAction to OutcomeDeployOperation
route and follows the PLT32 symbols at +984 and +810. Both complete
callers match outside relocations, with 3195/3545 and 1833/2146 raw
bytes equal. Neither parent nor any alternative instantiation counts
as a new window. The CIE and CFI for each caller and child agree.
No LSDA is present. All extents come from .eh_frame.

The roles include question, standaloneOutcome and questionOutcome.
The standalone branch references sideNames and the seven-byte
newtype name SideMap at 0x5ea8db. The questionOutcome branch
references parent. The fields after the role include nameAndDescription
and keywordToHint. Both writers use UnvalidatedCollection for the latter.

## Implementation and comparison

[build.sh](build.sh) uses an isolated copy of the repository's MIT
serializer and locked RE-010 rmp 0.8.14 harness. For Template only,
nameAndDescription becomes a derived tuple struct containing two
UnvalidatedString fields as in the decoder model. SideMap wraps an
array of length two. With a tuple instead of the array, neither writer
passes the extent check and neither has the SideMap data operand.
These are compatible source choices. Exact original Rust types and
compiler options remain unknown.

| Start | Extent | Tuple control | Raw equal | Equal outside relocations | Matched calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2901520 | 1738 | 1726 | 1594 | 1594/1594 | 21/29 |
| 0x2900d90 | 1023 | 1011 | 881 | 881/883 | 10/24 |

[bodies.bin](bodies.bin) and [comparison.json](comparison.json) keep
both full bodies, raw differences, masks, literals, callees, unwind
records and control hashes. The longer writer has 29 PLT32 and seven
PC32 operands. The shorter has 24 PLT32 and 11 PC32. All are four
bytes with addend -4. Each PC32 string is checked at its target.
The checker rejects changed literals, a shortened body, mutations
at both boundaries, a call opcode change and an interior mutation.

Only 0x2901520 qualifies. At 0x2900ead the node has
`41 80 7f 0b 01 75 1e` and the object has `41 80 7f 0b 00 74 1e`.
Offsets +289 and +290 stay unmasked. Both skip the nameAndDescription
key for Boolean false, but a byte of 2 distinguishes them. This is the
same kind of difference observed for SettleQuestion2 at 0x29001dc.

## Reproduce
The build extracts the serializer at the reference above with git archive.
The later OrderWire change in df04e8870d affects code generation across
the crate. The locked dependencies and harness sources are unchanged.

From the repository root on Linux x86-64 with Rust 1.95.0, offline.
[offline.log](offline.log) records two clean builds. No captured or
compiled program is executed.

```sh
p=research/work-items/RE-005-i3912-registration-template
for n in c d; do
  bash "$p/build.sh" "work/tfresh13$n"
  python3 "$p/check.py" --objects "work/tfresh13$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The matched copy has 16 reserve calls, four header calls and one
collection call with matching helper bodies outside relocations.
Seven string calls and the SideMap call reach helpers with different
extents. The shorter copy has 14 unresolved calls. Neither writer
requires a vtable or jump table operand. Transitive calls, placement,
full data and ELF identity remain open. No gate change. Next compare
the layout of the conditional key blocks before and after ThinLTO.
