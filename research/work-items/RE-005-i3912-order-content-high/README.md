# RE-005 #3912 · Buffered OrderAction at 0x571e250

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree ea08a19031. Static analysis and compilation only.

## Question and result

The [Action reader](../RE-005-action-reader-4d8bd80/) left this nested
destination open. Calls at 0x4d8c79e and 0x51755a4 reach the complete
FDE [0x571e250, 0x571f736), file offsets [0x571d250, 0x571e736).
The [lower reader probe](../RE-005-action-order-2026bb0/) produces
the same 5,350-byte Rust object symbol for this second address. Both
fresh builds agree with its original bytes at offset 4136. The registry
reuses that slice. One more target interval, zero new compiled sections.
The dependency allocation follows the original action-wire serde window.

5,022 positions match raw. All 4,970 fixed bytes agree after excluding
only the 40 PC32, 37 PLT32 and 18 GOTPCREL four-byte object fields.
The placed CIE and 84-byte FDE agree, as does the 161-byte LSDA.
The target body hashes differ. Relative to 0x20c8420, 31 PC32 and 35
PLT32 destinations change. All 18 GOT slot addresses agree. The
[comparison](comparison.json) records both addresses at each operand.
The [log](offline.log) gives offset, relocation type, high and low
destinations, GOT contents where applicable and source interpretation.

## Observations

The 15 signed offsets relative to 0x92f0d0 match the object dispatch.
Offsets +939 and +1009 reference orders, grouping and builder at
0x64b5bd0. Offset +2041 references the three-element OrderAction
descriptor at 0x64af428. The same three cleanup calls identified by the
[drop probe](../RE-005-node115-wire-high-order-drop/) reach 0x57aa380.

| Meaning inferred from Rust | Field offsets | Target |
| --- | --- | --- |
| Orders vector | 1442, 2183 | 0x56952c0 |
| Grouping enum | 1251 | 0x569cb70 |
| Optional builder | 1616, 2409 | 0x56a4a40 |
| Grouping conversion | 4066 | 0x50d88f0 |

The two formatter bodies match at six PC32 references. The remaining
34 PC32 references check the table, 21 byte regions, five slices, six
vtable references and a source location. Vtable layout and method
boundaries are checked. The location retains the path suffix, line and
column, excluding the build path prefix and length.

The object definitions qualify outside their recorded relocations for
15 helpers at 34 PLT32 sites. At 0x4891cf0 the custom error body is 220
bytes versus 218. Two sites use the external unwind symbol at 0x63f0a50.
GOT contents are observations. Import resolution, vtable method identity,
recursive helper placement and behavior remain open. No helper credit
or gate change. Next compare the high custom error with the lower
reader's 220 versus 218 miss at 0x18bdbb0.

## Lower packet control

Both current builds reproduce the original lower parent bytes.
Running the older order.py --objects check also compares lower helper
metadata and reports object drift. Comparing its build output to the
stored records found a changed MapDeserializer drop alias and four bytes
of FDE padding switching between 0x21def40 and 0x21defe0. The higher
reader's +5308 relocation reaches 0x57ad400. The verifier accepts either
the JSON or MessagePack drop symbol here, requires a matching helper
body and labels the error parameter ambiguous. No padding allowance
is used for the high parent. The lower records are unchanged.

## Controls and reproduction

The inherited optional builder-share vector control gives 5,306 bytes.
The defaulted vector fits this build. Field types and the opaque grouping
error model remain inferred. Truncated and corrupted switch tables,
reversed keys, a two-element descriptor, both extent changes and a bit
flip at every byte fail verification. The mutation check uses measured
target displacements. It does not predict the final link.

Run from the root with Bash, Python 3.12, pyelftools 0.33, rustc 1.95.0
and the locked offline ThinLTO probe. Use fresh output directories.

```bash
p=research/work-items/RE-005-action-order-2026bb0
q=research/work-items/RE-005-i3912-order-content-high
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/ord71a
bash "$p/build.sh" work/ord71b
bash "$p/build.sh" work/ord71opt optional
python3 -B "$q/check.py" work/ord71{a,b,opt} >work/oreplay71.log
diff -u "$q/offline.log" work/oreplay71.log
objdump -d -Mintel --start-address=0x571e250 --stop-address=0x571f736 artifacts/node/115/hl-node
```

Capture used --record, followed by --register through the existing
registry helper. No node, visor or harness executable ran.
