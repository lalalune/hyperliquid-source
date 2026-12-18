# RE-002 #3929 rechecking the allocation rows after L1Map insertion changed

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At 75ac873a2a21, verification of new #115 work failed on the source digest
in RE-002-node115-alloc-ring-row-units. Commit 6adb67f248 changed the
occupied arm of insert from replacement through a mutable reference to
the entry insertion method and added a test. The original source digest
is in `original-pins.txt` and can be recovered at 6adb67f248^.

Using rustc 1.95.0 and the revised source, the fresh build reproduced the full
stored records.json and bodies.bin exactly. The per-layout compiler controls
include both matches and divergent output. The existing tests rejected
changed code, exception tables and allocation targets and checked registry
bindings. The active manifest updates the one source digest. Neither stored
output nor the compiler settings, comparisons, registry or gate count changed.
The original limits on type identity and callers still apply.

```sh
p=research/work-items/RE-002-node115-alloc-ring-row-units
python3 -B "$p/rebuild.py"
python3 -B "$p/rebuild.py" --build work/ring-current
python3 -B "$p/rebuild.py" --controls work/ring-controls
python3 -B tools/run_tests.py tests --only test_node115_alloc_ring_row_units.py
```
