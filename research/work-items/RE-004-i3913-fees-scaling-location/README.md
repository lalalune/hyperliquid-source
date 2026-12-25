# RE-004 #3913: the panic Location of the fee scaling, from the function that uses it

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. The node is read as data;
neither it nor a rebuilt program is run or linked. rustc 1.95.0.

`0x6493610` (24 bytes, `.data.rel.ro`) is the `core::panic::Location` `l1/src/fees/compute.rs:45:42`. It was registered
from a probe that only holds panic sites (`RE-004-i3913-fees-data-objects`). The review asked for a compiled fees source
that produces it. This packet has one.

## Result

`harness/l1/src/fees/compute.rs` is the conversion of a fill's fee distribution (`0x46a6860`, 367 bytes), written as a
module of a crate at the path that the node names. In the compiled object ([scaled.o](scaled.o), unchanged rustc output):

- the function equals `0x46a6860` in all bytes outside its 8 relocation fields, and its unwind record (range, call frame
  program, CIE, personality, exception table) is equal;
- its fields at +0x10f, +0x11e and +0x12d name one constant, as in the node, where all three reach `0x6493610`;
- that constant has the 24 bytes of `0x6493610`, and its pointer reaches the text `l1/src/fees/compute.rs`. The node's
  pointer (`R_X86_64_RELATIVE` addend) reaches the same text.

One `unwrap` serves all five amounts, which is why three panic paths share one Location.

## Observed, and arranged

The path, line 45 and column 42 are read from the node, and the source was laid out so that its `unwrap` is there.
Equality of the line and column is therefore no evidence about the rest of the node's file. Independent of that layout are
the code, the number of uses, their places and the sharing of one Location. Type and field names are inferences.
16 codegen units and ThinLTO are the harness profile; with 1 unit the function has 371 bytes.

No registry row is changed: `0x6493610` and `0x46a6860` are registered already.

## Reproduce

```sh
p=research/work-items/RE-004-i3913-fees-scaling-location
python3 -B $p/site.py
python3 -B $p/site.py --rebuild "$(mktemp -d)"
python3 -m unittest tests.test_fees_scaling_location_115
```

[offline.log](offline.log) is the output of the first command. The controls change one bit in every byte of the code
outside the fields, of the Location and of the file name in the stored object.

**Not run:** `site.py --rebuild`. `scaled.o` comes from a cross build of the same seven harness files with the same profile
and jemalloc settings (macOS host, `--target x86_64-unknown-linux-gnu`, 16 units, plus `-Awarnings`, without `--locked`), started from the draft folder. The host had no
disk space left for a second build, so the packet's own rebuild command is untested and the build has been seen once.
