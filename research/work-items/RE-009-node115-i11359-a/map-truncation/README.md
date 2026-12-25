# RE-009 #11359 · Truncated ABCI restart maps after a valid field

Storage / abci. Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 740bde3f0115e644541f659938e5a2c67acc0471. Static observations
at the local reader identified by the parent and map-presence packets.
Assume fresh markers, normal depth and normal allocation.

## Evidence

offline.log contains whole FDE hashes, selected instruction bytes and
signed table entries. Addresses are ELF VAs. The previous packet injected
skip outcomes. This follows the actual no-value path and distinguishes
four incomplete inputs, including the cursor position on error.

| Incomplete input | Observed path | Tag | Reader position |
|---|---|---|---|
| Map16 or map32 count | 0x57834c entries de/df to 0x1b4594d/0x1b4597e, shortage at 0x1b45a4d | 1 | end |
| Required next key absent | 0x1b45142 to 0x1b45e41 | 0 | end |
| Short fixstr key | 0x1b45425 to 0x1b45fbf | 1 | after marker, before partial bytes |
| Unknown key followed by EOF | 0x1b451e7 to 0x19ccaf0, empty branch 0x19ccb33, return to 0x1b451ec | 0 | end |

Fixmap takes the low nibble. Wider counts use a rotate or byte swap.
The key marker advances the cursor at 0x1b45155. The fixed string
subtracts its length in RCX and branches on borrow before either cursor
store. The unknown-value error reaches 0x1b45ffc via 0x1b45e06, joining
both key errors. The test at 0x1b46006 skips destruction only for a null
slot. Otherwise 0x18802e0 and the release slot run before forwarding
R13B at 0x1b46095. See map-presence for that slot's relocation and
the missing versus duplicate diagnostics. These errors precede the
missing-field test even when no value has been installed.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0. Use make fde-index if needed. Static helper routines are reused
from map-presence. Only the independent std-only probe runs.

```sh
p=research/work-items/RE-009-node115-i11359-a/map-truncation
python3 -B "$p/replay.py" >work/trunc.log
cmp "$p/offline.log" work/trunc.log
rustc --edition 2021 -O "$p/probe.rs" -o work/i11359-trunc
work/i11359-trunc >work/trunc-cases
{ head -26 work/trunc-cases; grep '^\[82, 00, 58, a8' work/trunc-cases; tail -6 work/trunc-cases; sha256sum work/trunc-cases; } >work/trunc-summary
cmp "$p/cases.log" work/trunc-summary
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

4023/4023 projected outcomes passed. 3968 short strings cover lengths
1 through 31 with every smaller payload, four map headers, with and
without an installed child. Controls include swapped counts, u32 maximum,
all fixmap counts, complete duplicate, changed last name byte and
missing ignored value. Position is relative to map start. Release means
a prior child must be dropped on error. X injects successful Exchange
decoding. Tests stop at this boundary and do not decode real state.
No captured execution, compiled match, masks, registry request or gate.
Next resolve nonempty ignored values via the indirect call at 0x19ccb99.
Certificate, restart and recorded root comparisons remain outstanding.
