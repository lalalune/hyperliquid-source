# RE-009 #3923 · ABCI priority tracker checkpoint field

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component abci. Reference checkout ddc5467f9d. All addresses are ELF
VAs. The mapped inventory listed this range as a bracketed residual.
Can the state writer, its five fields and the two optional doubles in
the nested delay record account for the full range?

## Evidence

The registered ABCI writer at 0x422ed40 calls 0x3c13960 at 0x422ee82.
At 0x3c1539d the latter passes its record +0x1d38 to the call at
0x3c153ac. That destination is the complete FDE [0x3d35550,0x3d35aed).
The helper checks serializer +11 for key emission, writes `pt` in named
mode and asks for a five-element map or array. These are the offsets
within the argument in rdx, followed in wire order.

| Field | Native observations |
|---|---|
| gpa | At +136 the word 2^63 selects nil. The other arm passes the address at +136, the name GossipPriorityGasAuctions and length 25 to 0x41a2600. |
| gpc | One field gm. Its word at +160 goes to 0x3d517e0. |
| pgp | The address at +64 goes to collect_seq at 0x4171970. |
| prp | The name PriorityRateDelayParams and count 6 go to 0x419a000. The d, D and r values at +32, +40 and +48 use 0x4199450. Field b tests the dword at +0 against one, selecting the double at +8 or 0x4199820. Field a takes the byte at +56 to 0x4199640. Field A forwards +16 and +24 at 0x3d35a63 to the [optional writer](../RE-009-i3923-abci-option-f64-field/). |
| mdb | The final word at +168 goes to 0x3d517e0. The emitted name is mdb. |

[priority.rs](priority.rs) models the observed order. The
[related reader](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/exch.rs)
suggests the type names and duration interpretation. The writer
does not test outer options for gpc or prp here. Its emitted mdb
also differs from the reader's primary name gp. Original type names,
units and the relationship between these two representations are
inferences. The auction and paid rows model stride and argument
passing only. In particular the 72-byte paid container is a stand-in
and does not implement the node's map.

## Reproduce

From checkout root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). Use a fresh output
directory. Only compiler tools run. No capture or linked probe runs.

```sh
p=research/work-items/RE-009-i3923-abci-priority-tracker-field
b=research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$b/Cargo.toml"
python3 -B "$p/rebuild.py" work/abci-priority
python3 -B "$p/verify_pt.py" work/abci-priority >work/abci-priority.log
cmp "$p/offline.log" work/abci-priority.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial capture passed --save to verify_pt.py. Recreate the
registration from the base with `bash "$p/register.sh"` and
`make catalogue`. The registration uses the existing account-scan
staging pattern for fp-abci.json. The index holds the two evidence pins.

## Implementation and comparison

[rebuild.py](rebuild.py) extends the MIT optional-field build. The
same locked rmp 0.8.14 and rmp-serde 1.3.0 vendor copies are used.
It also outlines serialize_newtype_struct. Release ThinLTO, 16
codegen units, opt-level 3, overflow checks, four jobs, save-temps.
Three small enclosing types retain the shared field out of line.
Compiling transparent scalar wrappers in the writer crate produced
1464 bytes in the exploratory build. Moving Duration and Wei to
the harness's fu crate delayed the loads of d, D and mdb across
their key writes. The two independent final builds agree including
the extracted helper code and unwind data.

One match among same-size #115 FDEs. The complete compiler STT_FUNC
agrees on 1286/1437 raw bytes and 1257/1257 outside relocation fields.
The only masks are 15 PC32 literals and 30 PLT32 calls, four bytes
each with addend −4. The checker verifies every compiler literal
against native data and every role against the decoded destination.
The object and target CIE agree raw. The 76-byte FDE agrees after
placing the CIE distance and initial PC. A fresh pair of builds
gave different object-local CIE distances (0x780 and 0x7d0).
The verifier places both independently and keeps the first capture
in census.json. It requires identical code, CIE and CFI instructions. There is no LSDA.
[census.json](census.json) retains target bytes, raw differences,
relocations, decoded bindings, helper results and controls.
[bodies.bin](bodies.bin) holds only the unplaced compiler body.

Changing mdb to bad keeps all fixed bytes equal but fails the literal
check. Making A required produces 1417 bytes. The checker rejects
one low-bit flip at every fixed byte, an operand flip in every slot,
and one-byte short and long bodies. [offline.log](offline.log) shows
the results. A displacement change alone survives the masked comparison.

## Limits

Ten of thirteen direct helper bodies match outside their own relocations
in this build, including write_str and serialize_f64. The newtype,
integer and sequence helpers give 728/935, 1966/626 and 638/1955 bytes
respectively. No helper gets new credit. The 316-byte optional child
remains a single existing entry. This record does not establish
independent final placement, transitive calls, a full checkpoint model,
or a component denominator. No gate change. Next recover the actual
paid-map iterator and 0x4171970 element encoding and cleanup.
