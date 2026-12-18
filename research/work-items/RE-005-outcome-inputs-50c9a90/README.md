# RE-005 #3912 · Two pretty JSON writers under OutcomeDeployOperation

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 656239b0f21c18c052380a0ca7367626f804749b with the adjacent
[Template probe](../RE-005-outcome-template-50c1800/). ELF virtual
addresses. Static analysis only. No captured or probe executable ran.

## Evidence

| Inferred input | Complete .text FDE | Direct call sites | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| PricedTemplateInstance | [0x50c9a90, 0x50c9fcf) | 0x50c3e9e, 0x50c40c6 | 1245/1343 | 1231/1231 | 28 |
| OutcomeArgs | [0x50ca430, 0x50ca76c) | 0x50c4706, 0x5131196 | 742/828 | 732/732 | 24 |

The first three call sites belong to 0x50c35b0. The last is in
0x5131140. These are observed direct edges only. The first writer
passes id, keywordToValue and deployerFeeScale to 0x510d230. At
0x50c9c97 it passes an iterator to 0x502e380 between two string
escapes. The second formats quoteToken through 0x4dfe400 at 0x50ca4de,
writes nameAndDescription through 0x50bc7c0 and delegates the last
field to 0x5115180. Both writers check for underflow before they
decrement indentation. Only the second calls 0x5b2c010 for the newline.

[inputs.rs](inputs.rs) tests the layout suggested by
[outcome.rs](../../../src/node115-alt-trading-action-serialize/src/outcome.rs).
It uses Text, Index, a pair of Text values, the Template probe's SideNames
and a sequence over L1Map entries. These stand for possible wrappers.
[finish.rs](finish.rs) specializes the nonempty map end for a borrowed
byte vector. In the temporary serde_json copy the formatter borrows
the depth counter through the newline write. Keeping its value instead
gives the same two lengths but sub/jb in place of test/je and dec.
[control.py](control.py) detects 72 and 66 fixed differences respectively.

## Implementation and comparison

Two fresh rustc 1.95.0 ThinLTO builds agree on objects, fields, direct
children and frames. [bodies.bin](bodies.bin) contains untouched object
code. Neither function is raw equal. [census.py](census.py) compares
the linked symbols and both CIE and CFI programs without frame addresses.
Neither FDE has an LSDA. It withholds both target bodies together using
00 and ff fills and resolves the four-byte PC32, PLT32 and GOTPCREL
fields as destination minus operand VA minus four. It checks the keys
against sibling writers, uses 0x50bf960 for common helpers and panic
sites and takes the newline and subtraction path from 0x50c35b0.
The sequence helper uses a [pair-store comparison](../RE-002-i3929-pair-store-json-seq/)
with stand-in types. Placements agree in both trials and are diagnostic
only. Moving any destination by one, flipping either endpoint and
changing either length by one all fail. See [census.json](census.json)
and [offline.log](offline.log).

The same builds qualify escape, decimal, pair, side names and slice
extension outside their own relocations. Key, sequence and reserve
differ in size. No helper credit. The memcpy import and three panic
slots resolve in #115. The formatter underflow location is 2032:47
in the probe and 2032:9 in #115 because the reborrow changes the
column. The other two line/column pairs agree. Path bytes, complete
linker layout, transitive helper calls, data and vtables remain open.
No gate change. Next test these specializations together in the
enclosing 0x50c35b0 writer.

## Reproduce

Linux x86-64, Python 3.12, GNU binutils 2.42. Run from repository root
with fresh build paths. [build.sh](build.sh) uses the locked RE-010
indented harness with private copies of serde_core 1.0.229 and
serde_json 1.0.154, overflow checks, 13 dependency units and three
binary units. It keeps key and ordinary struct ends outlined while
inlining tuple, sequence and the specialized formatter end.

```sh
d=research/work-items/RE-005-outcome-inputs-50c9a90
objdump -d --start-address=0x50c9a90 --stop-address=0x50c9fcf artifacts/node/115/hl-node
objdump -d --start-address=0x50ca430 --stop-address=0x50ca76c artifacts/node/115/hl-node
bash "$d/build.sh" work/inp12c
bash "$d/build.sh" work/inp12d
bash "$d/build.sh" work/inp12control control
python3 -B "$d/census.py" --builds work/inp12c work/inp12d
python3 -B "$d/control.py" work/inp12control
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration add `--write --register` to the paired comparison,
then run `make catalogue`. Registration uses register_census_delta
and byte_windows_io with fp-action-wire.json.
