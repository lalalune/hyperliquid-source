# RE-006 orderbook-p03: spot trigger row builder 0x58ecac0 (complete extent)

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.

## Result

`trigger::normal` compiles to 1,569 bytes, the extent of 0x58ecac0..0x58ed0e1. 1,437 bytes are equal raw. The other
differences are inside 40 four-byte relocation fields. Placing those with S + A - P gives all 1,569 bytes. The 88-byte
exception table is equal. The object FDE has four more trailing zero bytes (and the matching length word) than #115.

This replaces the earlier partial record (1,568 bytes, 285 of 313 instructions equal with registers masked). The field
offsets, trigger text and outcome keys come from [RE-006-i3915-trigger-row](../RE-006-i3915-trigger-row/) (MIT).

## What closed the gap

* The one missing byte was the order of two PHIs. #115 merges the symbol capacity before its length, so the shared
  constant 9 is spilled as the capacity before malloc. Swapping only those PHIs in the old build's final IR with the
  LLVM 22.1.2 llc adds the byte.
* `price` now borrows its quantity (`n: &u64`) and is in another module than its caller. The borrowed local is promoted
  in the same round as the inlined name, which changes the order in which the name's three words are merged. Borrowing
  the index or the size instead gives the same body, so which argument is borrowed in the original is not known.
* `name` is in its own module and uses the plain literal. The indirect `static` used before is not needed.
* The `cold_path` hint on the missing size is gone.

## Build setting that is not explained

At LLVM's default likely-branch weight (2000) for every input, two cold blocks swap places: the saturation block
(0x58ed014) and the first token unwrap (0x58ed005). 27 placed bytes differ, all in those blocks and the two branches to
them. Building the metadata rlib (`meta.rs`, the token lookup) with `-likely-branch-weight=1024` or `1200` gives the
#115 order; 1600 does not. [RE-012-info-spot-trailing-115](../RE-012-info-spot-trailing-115/) needed the same setting for
the same two blocks. Neither the flag nor the crate boundary is inferred to be original. #115 only shows that the
unwrap is estimated to be more frequent than the saturation. About 400 source variants of the key, size and token
lookups at the default weight did not reproduce that order together with the rest of the body.

## Inference and unknowns

Inference: field names, and the role as the frontend open-order row for a waiting spot trigger order. Callers are
0x58ea606 and 0x58eeb50. The lookup, collector and kind functions are declared, not linked. Panic Locations are checked
against l1/src/spot_meta.rs lines 119, 590 and 1055 in #115; the source here has its own lines. Unknown: the original
input type beyond the projected fields, and the source reason for the branch estimate above.

## Reproduce

rustc 1.95.0, Capstone and pyelftools. [offline.log](offline.log) has the output. record.py builds twice, runs the two
weight controls, flips every byte outside the fields and shifts every destination.

```sh
d=research/work-items/RE-006-node115-orderbook-p03-trigger-row-58ecac0
(cd $d && sha256sum -c MANIFEST.sha256)
python3 $d/record.py --out work/trigger-row
python3 tools/run_tests.py --only tests/test_orderbook_p03_trigger_row_58ecac0_115.py
```
