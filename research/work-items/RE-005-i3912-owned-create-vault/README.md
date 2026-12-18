# RE-005 #3912 · Owned CreateVault and the optional fee

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 6fd3fbc9c1 plus RE-005-i3912-owned-liquidate for the
owned writer. Which Rust count expression reproduces the conditional
maxUsdcFee and preserves the outlined struct and field writers?
Static comparison only.

## Observations

ELF VAs, exclusive ends. The block at 0x36b544c in 0x36b3f80 advances
the payload pointer by eight and supplies Action, CreateVault, type
and createVault to the call at 0x36b54b1. FDE 0xef5258 spans
0x46c9110..0x46c944b. The borrowed writer at 0x46c8ad0 is separate.
See census.json for caller bytes, hashes, differing offsets, relocations,
literal and helper bindings, CIE and FDE programs.

At 0x46c912d the first payload word enters r13. The cmp at 0x46c9130
sets carry when that word is zero. The mov of five preserves carry,
then sbb at 0x46c913a gives four for zero and five for one. This count
in r8 reaches 0x471b960 via 0x46c9146. The name and description pairs
are at +0x18/+0x20 and +0x30/+0x38. The initialUsd and nonce writers
consume qwords from +0x40 and +0x48. At 0x46c92db a zero test on r13
skips the final field. The present path loads +8 into r9 and calls
0x471add0 at 0x46c92fe with the maxUsdcFee key at 0x7da3d7.

## Reconstruction and controls

build.sh uses the adjacent owned-liquidate probe and replaces the
derived CreateVault serializer in a private copy with the MIT impl.rs.
The four-unit ThinLTO build keeps the serializer outlined. The field
count adds zero for None or one for Some. Replacing just that expression
with a conversion of is_some() to usize gives 817 bytes instead of
827. This evidence constrains code generation and does not identify
the original Rust syntax or compiler partition. Other enum members
exercise the shared writers.

Two independent builds reproduce the full comparison record and
unlinked bytes. One registered arm, zero raw-identical, one
relocation-qualified, zero unmatched. 769/827 bytes agree raw, all
767 outside 15 four-byte PC32 or PLT32 operands with addend -4.
The linked body qualifies too. Truncation and every single unmasked
byte flip fail. Each changed displacement passes the mask but changes
the resolved target. The verifier checks the literals, helper symbols
and lengths. The arm and three matching helpers agree in CIE and FDE
programs excluding CIE distance and initial PC, without LSDA.
No vtable calls observed in the arm.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU nm 2.42, Cargo and rustc
1.95.0. Run from repository root using fresh outputs or reuse the two
verified dependency builds of each earlier packet. No ELF execution.

```sh
g=research/work-items/RE-005-i3912-owned-gov
l=research/work-items/RE-005-i3912-owned-liquidate
p=research/work-items/RE-005-i3912-owned-create-vault
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$l/build.sh" work/liquid9$i work/gov9$i
    bash "$p/build.sh" work/cv9$i work/gov9$i work/liquid9$i
done
python3 -B "$p/census.py" --builds work/cv9a work/cv9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the two-build check to regenerate census.json and
bodies.bin. Register with `python3 -B "$p/register.py"` followed by
`make catalogue`. offline.log retains the build and control output.

## Remaining gaps

The struct helper 0x471b960 (238 bytes), optional field helper
0x471add0 (206) and write_uint 0x3d51450 (901) agree in object
and linked form outside their own relocations. write_str 0x41c6610
has 650 compiled versus 532 target bytes. Reserve 0x43bd910 has
127 versus 142. No helper credit. Their transitive bindings, final
placement, data identity, behavior and the component denominator
remain open. No gate change. Next compare the 901-byte write_uint
against the 926-byte candidate reached by the larger owned-gov build.
