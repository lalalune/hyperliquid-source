# RE-005 #3912 · Owned trailing stop at 0x46d3950

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 6fd3fbc9c1 and the adjacent owned-raw-bole packet for the
derived variant control. Can the owned serializer select both retracement
variants inline with a single linked newtype writer? Static analysis only.

## Observations

ELF VAs, ends exclusive. The block at 0x36b688a in 0x36b3f80 advances
the payload by eight and passes Action, TrailingStopOrder, type and
trailingStop. The call at 0x36b68ef reaches 0x46d3950..0x46d3da0
(FDE 0xef5c14). The already compared borrowed writer starts at the
exclusive end. census.json retains caller bytes, hashes, differences,
relocations, bindings, CIE and FDE instructions and helper checks.

The writer byte at +0x1b selects map 0x87 or array 0x97. The dword at
payload +0x50 feeds write_uint. At 0x46d3a40 the first boolean comes
from +0x54. It is combined with 0xc2 and passed to 0x3d52310. The
size string uses +0x28 and +0x30. The second boolean at +0x55 goes
to 0x4199740. At 0x46d3b94 the first payload dword is compared with
one. Equality selects px and variant one at 0x46d3bbc. The other
branch selects pct and variant zero at 0x46d3c0f. Both reach 0x41a9150
with RetracementWire and payload +8. The last field uses +0x38 and
calls 0x471b5e0.

## Reconstruction and controls

The MIT variant.rs tests distinct Text and DecimalString wrappers and
an inlined match in a private copy of the owned-send build. These are
hypotheses. The derived Text/Text variant in the same 18-unit owned
driver yields 1015 bytes and a separate call to the enum serializer.
The selected probe produces two different newtype symbols resolving
to the same linked address. Both helper records agree, including object
hash and bindings. They count once in the helper denominator.

Two builds agree on unlinked bytes and comparison records after dropping
the numeric .llvm suffix on the private Marker::to_u8 symbol. Both
original names are in offline.log. The comparator resolves the full
symbol before removing that suffix. No instruction or relocation mask
changes for this metadata difference.

One registered arm, zero raw-equal, one relocation-qualified, zero
unmatched. 1005/1104 bytes equal raw and 1004/1004 outside 25 PC32
or PLT32 four-byte operands with addend -4. The linked arm qualifies
too. Every unmasked byte flip and truncation fails. Changes to each
displacement survive masking but fail destination equality. The arm
and six qualifying helpers have equal CIE and FDE programs excluding
CIE distance and initial PC. No LSDA or vtable dispatch in the arm.

## Reproduce

From repository root on Linux x86-64 with rustc and Cargo 1.95.0,
GNU nm 2.42, Python 3.12.3 and pyelftools 0.33. Use fresh directories
or reuse both verified dependency builds. Neither ELF is executed.

```sh
g=research/work-items/RE-005-i3912-owned-gov
s=research/work-items/RE-005-i3912-owned-send
b=research/work-items/RE-005-i3912-owned-raw-bole
p=research/work-items/RE-005-i3912-owned-trailing-stop
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$s/build.sh" work/send9$i work/gov9$i
    bash "$b/build.sh" work/more9$i work/send9$i work/gov9$i
    bash "$p/build.sh" work/ts9$i work/gov9$i work/send9$i
done
python3 -B "$p/census.py" --builds work/ts9a work/more9a work/ts9b work/more9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write with the two-build check to regenerate census.json and
bodies.bin. Register with `python3 -B "$p/register.py"` then
`make catalogue`.

## Limits

Six of seven distinct helpers qualify in object and linked form. The
write_uint call at 0x46d3a31 reaches 0x3d51450 with 901 target bytes
versus 926 compiled. No helper credit. Transitive callees, placement,
behavior, data and the component denominator remain open. No gate change.
Next test the smaller owned-create-vault driver's write_uint partition
with the explicit retracement serializer.
