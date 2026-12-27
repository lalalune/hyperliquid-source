# RE-001 #3906 and RE-002 #11364 · Borrowed L1Map rows at 0x2cfddf0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on `35d6a5922d4`. Does the provisional Foundation list's
780-byte collector used by SeqMap Debug agree through all calls and its
exception paths?

The [Orderbook reconstruction](../RE-006-node115-orderbook-ref-rows-map-2cfddf0/)
reproduces 744 bytes outside nine displacement fields. Its fresh two-unit
library build reproduced the saved body and census. The post-ThinLTO
symbol has one complete matching extent. Its CIE, CFA instructions,
personality, LSDA and type fields agree under the existing
[unwind comparison](../RE-002-i11364-unwind-sweep-foundation-readers/).
See [the ledger](results.tsv) and [offline run](offline.log).

Each signed displacement is the recorded call destination or GOT slot
minus the address immediately after the field. Four E8 and five FF 15
instructions use four-byte fields with addend −4. The linker inputs
come from the earlier census. Replay checks every slot against .rela.dyn
and all 780 placed bytes against the complete #115 FDE without masks.
Tests perturb each destination, the field metadata and a slot binding.

The prior candidate stays in the Orderbook registry entry. This comparison
does not settle ownership between the provisional list and the registry.
The earlier shrink, tree bulk construction and driftsort helpers still have
different lengths in this build. Allocator and unwind calls remain external.
No claim of independent layout, whole-node equivalence or a completed gate.

## Replay

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-ref-rows
old=research/work-items/RE-006-node115-orderbook-ref-rows-map-2cfddf0
sh "$old/build.sh" work/data27/refrows
python3 -B "$old/verify.py" --objects work/data27/refrows
python3 -B "$p/replay.py" --objects work/data27/refrows
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_ref_rows_115.py tests/test_orderbook_ref_rows_map_2cfddf0_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
