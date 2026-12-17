# RE-001 · node 115 · same-destination duplicates of registered foundation windows

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

Question: which unregistered complete .text FDEs are byte-for-byte the same function as a registered
foundation window, down to every call, jump-table and data destination?

## Observations

- build.py --census lists unregistered complete FDEs whose immediate-masked instruction sequence equals
  that of a registered offset-aligned node115 window of at most 400 bytes, keeping families with a
  foundation canonical, plus, for every foundation window over 400 bytes, all unregistered complete FDEs of
  exactly its length with no shape filter (census.json; counts in offline.log).
- build.py --match tries every foundation canonical of a family and accepts a candidate only if (1) the canonical window has a binary compiled source that
  is not a placed (predicted-operand) body and is not itself a twin window, (2) that compiled source compares
  relocation-qualified with the canonical's own target bytes, (3) the same compiled source compares
  relocation-qualified with the candidate, using the canonical's relocation list, and (4) every relocation
  field of the candidate resolves to exactly the destination the canonical's field resolves to (rule (h):
  same callees, GOT slots, jump tables and data).
- Result: 204 windows, 14,053 bytes, 12,000 raw-equal, duplicates of 47 canonicals (per-canonical counts in
  offline.log). Each new window reuses its canonical's source entry and dependency tag unchanged.

## Inference and limits

- Identical code with identical destinations at two addresses is read as the same monomorphization emitted
  twice (separate codegen units or crates). Credit is exactly as strong as the canonical's own claim:
  where the canonical is layout-equivalent, so is the duplicate. Labels name the canonical.
- Negative result: no FDE over 400 bytes passes for any larger foundation canonical; all accepted windows are
  at most 400 bytes.
- Dependency-tagged windows (rust-core, rust-alloc, vendored-crates) are not first-party credit.

Files: build.py (--census, --match, --register), census.json, windows.json, offline.log, MANIFEST.sha256.
Registry shard: research/byte-windows/foundation-same-destination-duplicates.json (ids node115-fdup-*).
Test: tests/test_foundation_same_destination_duplicates_115.py.
