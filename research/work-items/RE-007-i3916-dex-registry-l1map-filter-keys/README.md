# RE-007 3916 · filtered L1Map keys 0x22b2120 and copy 0x5aca0f0, unmatched

Component dex-registry, Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two previously unregistered FDEs of 813 bytes, both **unmatched same-extent candidates**. No gate change.

## Observed

- Both functions are Vec<u64>::from_iter over a filtered L1Map row iterator passed by pointer: rows of
  184 bytes (u64 key, 176-byte value), the VecDeque arm walks its two slices inline (swapping them when
  the first is empty), the `reeMap arm calls Iter::next out of line, and a row is kept when the word at
  value +0x48 is not zero. The callers are 0x2a84e60 (for 0x22b2120) and 0x5582180, 0x5585290 (for
  0x5aca0f0), dex-registry functions in the RE-001 owner table.
- [src/node115-dex-registry-l1map-filter-keys](../../../src/node115-dex-registry-l1map-filter-keys/)
  is the crate of [RE-007-i3916-dex-registry-l1map-keys](../RE-007-i3916-dex-registry-l1map-keys/)
  plus `filtered_keys` = `m.iter().filter(|(_, v)| v.0[9] != 0).map(|(k, _)| *k).collect()`
  (4 codegen units, ThinLTO, opt-level 3, overflow checks, jemalloc).
- [offline.log](offline.log): the rebuilt body is 813 bytes like both targets; raw equal 727 and 728
  bytes, 28 relocation-field bytes, 61 non-relocation differences each (offsets in the log and in
  [records.json](records.json)). The rebuild is identical to the committed [bodies.bin](bodies.bin).
- Inferred from a scratch disassembly diff, not part of the log: the difference is in the empty-ring
  path. 115 computes the value
  pointer (lea rdx,[rax+8]) before the redundant null test on the path where both ring slices are
  empty; the rebuild leaves it out there, so tail duplication and block placement differ from offset
  130 on.

## Inferences and limits

The 176-byte value type and the meaning of the +0x48 word are stand-ins. The source shape that makes
115's IR compute the value pointer as a GEP of the merged row pointer is not established.

## Reproduce

```sh
p=research/work-items/RE-007-i3916-dex-registry-l1map-filter-keys
python3 -B "$p/verify.py" --rebuild --report
python3 -B tools/run_tests.py --only tests/test_dex_registry_l1map_filter_keys_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first export used `--write`. Register with `python3 "$p/register.py"`.
