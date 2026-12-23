# RE-005 #3912 · AgentSetAbstraction and the owned Abstraction field

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can one typed Rust build reproduce both slot 78 MessagePack writers and
their two distinct enum field callees? All addresses are ELF VAs.
Static analysis only. The [census](census.json) includes the compiler
relocations, source and target hashes, unwind records and dispatch bytes.

## Observations

The [dispatcher inventory](../RE-005-i3912-action-rmp-fields/operands.tsv)
gives operand +10255 in 0x2bcbbf0 and 0x2bce570. Each block starts by
adding eight to the payload pointer. It loads Action, AgentSetAbstraction,
type and agentSetAbstraction. The two calls at 0x2bce3fe and 0x2bd0d7e
select these .text FDEs.

| Start | Exclusive end | FDE | Raw | Outside relocations |
| --- | --- | --- | --- | --- |
| 0x240e970 | 0x240ea78 | 0xd09ff8 | 247/264 | 244/244 |
| 0x240ea80 | 0x240eb9b | 0xd0a044 | 264/283 | 259/259 |
| 0x24596c0 | 0x2459998 | 0xd110b8 | 681/728 | 680/680 |

* Both parents take the delegate at +64. The owned writer reads byte
  +27 to select 0x82 or 0x92. The borrowed writer reads +11 and calls
  0x25e7670 or 0x25e7940 with length two. The tag key is conditional,
  the tag value unconditional. String writes test for result 2.
* At 0x240e9f8 and 0x240eb18 the input is a single unsigned byte.
  Both routes pass the eleven bytes of `abstraction` at 0x5ed60f.
  The calls at 0x240ea0e and 0x240eb30 reach 0x24596c0 and 0x2458130
  respectively. Both compare the field result to 0x8000000000000004.
* The owned field's table at 0x5ed130 has signed table-relative
  entries. In index order the destinations are function offsets
  59, 279, 187, 233, 138. Each path writes fixstr 0xa1 and a letter.
  The letter stores at offsets 99, 319, 227, 273, 178 give e, i, z, u,
  p. The ten reserve paths call 0x231e050. The borrowed field uses
  the table at 0x5ed11c and literal pointers for the same letters.
  Its 225-byte extent was already registered by
  [RE-010](../RE-010-node115-abstraction-field-writer/README.md).
  The new build independently reproduces it, 195 raw and 193 fixed.
  Only the first three extents are candidates. No vtable operand observed.

## Reconstruction and checks

The [driver](driver.rs) uses the MIT payload and five wire spellings in
`src/node115-alt-trading-action-serialize/src/{payloads,types}.rs` at
2eb80429e5. As in RE-010, StateA provides another key for the same
field method. Both it and the extra enum arm are harness choices.
The owned and borrowed labels follow from the respective Vec and
to_vec_named builds and the differing config offsets. The original
crate graph and exact private types remain inferred.

The [build](build.sh) uses the locked RE-010 dependencies, rmp 0.8.14,
rmp-serde 1.3.0 and serde 1.0.229. In temporary source copies it forces
the two struct starts inline and takes the tagged payload serializer
function pointer through black_box. It preserves all writes. Removing
the pointer escape produces unmatched parent extents 260 and 273.
Rust 1.95.0, 16 driver codegen units, ThinLTO, opt-level 3, overflow
checks enabled. These settings reproduce the selected bodies. Neither
the target nor probe is executed.

Two fresh builds give identical [object bodies](bodies.bin) and records.
[Offline results](offline.log) cover all six extents. The new three
have 1,192/1,275 raw bytes equal, 1,183/1,183 fixed, 20 PLT32 and
three PC32 fields, width four and addend -4. No raw-equal function.
The [checker](census.py) uses the RE-010 ELF object reader, follows the
compiled wrapper calls, checks both linked and object bytes, validates
all case destinations and resolves field symbols to the selected
instances. It compares CIE and FDE programs excluding the CIE distance
and initial PC. No LSDA. Placing checked operands in a scratch copy
reproduces the target. One bit flipped at every byte breaks comparison
or changes a destination. Both one-byte extent mutations fail.

The same builds reproduce the two previously registered 713-byte length
writers ([RE-002](../RE-002-node115-rmp-encode-link/README.md)).
Each agrees at 685 fixed bytes. Both call the same marker conversion
at +78, finish_grow at +226, +461 and +565, and the reserve helper
at +637, +670 and +703 (operand offsets). The reserve symbol also agrees
with the one called by the owned parent and field. Their target and
compiled destinations are recorded separately.

The borrowed and owned string helpers have different local lengths
from the node. Growth, marker and reserve lengths agree, but their
bodies remain unchecked here. No extra credit for these helpers, the
two length writers, borrowed field, dispatchers, twins, behavior or
an identity gate. Next isolate the byte-writer calls inside the two
string encoders.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and cargo/rustc 1.95.0. Use fresh build directories.

```sh
p=research/work-items/RE-005-agent-abstraction-240e970
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/aa90a
bash "$p/build.sh" work/aa90b
python3 -B "$p/census.py" --builds work/aa90a work/aa90b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
