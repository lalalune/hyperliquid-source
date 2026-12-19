# RE-005 #3929 · Which growth and long sort bodies serve group weights?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison on ab47b2846f. No window registration or gate change.

## Observations

The [weight vector](../RE-005-node115-serialization-weight-vector/)
build left 38 versus 100 bytes for growth and 295 versus 276 for the
large sort entry. This probe retains all nine readers and helpers in
that comparison and follows both unresolved calls. Link-time ELF VAs,
exclusive ends and decimal operand offsets follow. Each range uses
the corresponding indexed start and decoded FDE, recorded in records.json.

| Caller and operand | Slot or direct edge | Target extent | Raw | Fixed |
| --- | --- | --- | ---: | ---: |
| 0x232d520 +352 | 0x64e5018 | 0x59624d0..0x5962534 | 95/100 | 92/92 |
| 0x2dd27c0 +380 | 0x64e8670 | 0x4f383e0..0x4f384f4 | 245/276 | 244/244 |
| 0x4f383e0 +168 | direct | 0x4fa00e0..0x4fa0773 | 1639/1683 | 1639/1639 |
| 0x4fa00e0 +404, +1109, +1226, +1661 | 0x64eb498 | 0x4e7dce0..0x4e7e2c4 | 1446/1508 | 1444/1444 |

The other 547-byte vector at 0x232cb60 uses slot 0x64e5000
at +352. Both slots resolve to 0x59624d0. The growth body passes
alignment 8 and stride 32 and calls 0x5963650 at +54. Its +96
error transfer uses 0x64df498. The separate vector slots explain
why a test that checks only the final callee misses a wrong binding.

Quicksort calls itself through the same slot at +849 and calls drift
sort at +1388. The pivot 0x4e62730..0x4e627f7 and small sort
0x53f6c70..0x53f7332 also occur in the [two tree sorts](../RE-005-node115-serialization-heartbeat-bindings/).
The pivot has three section-local recursive calls. Their operands
remain fixed. For each of the three long sort rows above, two other
addresses from those trees have identical unlinked bytes. Substituting
either destination while retaining the measured bindings fails for
each row. This is four additional addresses and one additional distinct
unlinked body across the vector and heartbeat packets.

## Reconstruction and limits

[growth.py](growth.py) adapts the weight-vector probe, keeping the
decoder path and line 93 column 13 as supplied inputs. The upstream
append consumer is replaced with the [reserve probe](../RE-005-node115-serialization-header-vectors/reserve.rs)
specialized to a 20-byte key and u64. It pushes one row and retains
three capacity operations. These choices test compilation context.
They do not recover the original module layout or source types.

* Eight support codegen units produce 12 bodies including growth, the
  large sort entry and drift sort. Quicksort measures 1524 versus 1508.
* Three support units recover quicksort, pivot and small sort. Drift
  sort retains identical object bytes and linked frame program. This
  build's entry is 295 versus 276. The checker follows its object
  reference to drift sort and counts that body once across builds.
* The union covers 15 distinct addresses and 15 object hashes.
  [Raw records](records.json) and [replay](offline.log) give
  7658/7946 raw bytes, 7646/7646 fixed bytes outside 75 four-byte
  PC32, PLT32 or GOTPCREL fields, 597 CFA and 92 LSDA bytes.
  Controls reject one bit change per byte, truncations, frame and
  range changes, the other vector and all six sort substitutions.

No single build matches both ends of the long sort. The eight-unit
build still differs at 0x5963650 (156/233), 0x239f350 (383/384)
and 0x24ce380 (348/334). Allocator, panic and unwind runtimes and
dynamic imports remain external. No vtable is identified here.
Full placement, component identity and ELF equivalence remain open.

## Reproduction

Linux x86-64, Python 3.12, Capstone 5 and rustc 1.95.0. Rust 2021
with the 2024 allocator shim, opt-level 3, checked overflow, v0,
PIE, ThinLTO, seven consumer units and saved objects. Two captures
must agree. Initial generation used --write. Neither binary is run.

~~~sh
p=research/work-items/RE-005-node115-serialization-weight-growth
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/growth.py" >work/weight-growth.log
cmp "$p/offline.log" work/weight-growth.log
python3 -B -m unittest tests.test_serialization_addr20_u64_decode_115 tests.test_serialization_i3929_vec_decode_115 tests.test_serialization_greeting_maps_115 tests.test_serialization_heartbeat_snapshot_115
~~~
