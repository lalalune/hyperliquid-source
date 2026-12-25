# RE-009 #3910 · Blind relocation placement of a storage window

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Result

`0x232ae70`, the 507-byte `ArchiveIndex` clone of RE-009-node115-archive-index-clone, equals #115 in every byte after
its 13 relocation fields are filled in from the compiled objects ([records.json](records.json),
[placed.bin](placed.bin)). The registry holds it with masked fields at fd0f068803. The node copy used for the lookups has
the window set to `0xCC`. Eleven fields follow from the content of the symbol; two calls go to the nearest of several
equal copies, a heuristic. Method, rules and their limits are in
[the transport packet](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md), whose checker this one uses.

## Not placed

`0x3d48680` is a `Table::row_key`. The RE-009-i3910-table-entry-count build has three instances with its code, which
differ only in the `row_prefix` they call. One of them gives the bytes of #115, but only the masked field itself says
which instance the window is, so it is not claimed.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, under a minute
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave1_115.py
