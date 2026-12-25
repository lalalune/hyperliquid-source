# Vec<(&str, u64)>::dedup_by at node 115 0x5b2d070 (partial)

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Component: foundation, dependency rust-alloc (sysroot Vec::dedup_by instantiated by the generic base/src/l1_map from_iter); found on the consensus part list (3926, address proximity only).
- probe.rs and verify.py are unchanged copies from RE-001-i3919-l1map-from-iter-more. That packet already reported
  callee_equal true for this dedup_by at 0x5b2d070 (called from its windows 0x4d54eb0 and 0x4d56560) but did not register it.

## Result (offline.log)

One complete #115 FDE, 0x5b2d070..0x5b2d1c7, 343 bytes. The probe's `Vec<(&'static str, u64)>::dedup_by` (str_u64_tree's from_iter
closure) has the same length and equals #115 outside its 2 relocation fields (the bcmp GOT loads): 335 / 335 compared bytes.
All 335 single-byte flips and a one-byte shift of the target are rejected; two builds agree. Not raw-equal: the probe is not
linked at node addresses. One new window.

## Observations

- Rows are 24 bytes: a (ptr, len) key compared by length and then bcmp, and an 8-byte value. When two neighbouring keys are
  equal the closure swaps the two rows (ptr and value; the lengths are already equal) and returns true, so the later row's
  value survives in the earlier slot. No element is dropped (the rows hold no owned data).
- Direct callers: 0x4d54f39 (in 0x4d54eb0) and 0x4d565e9 (in 0x4d56560), the two registered L1Map::from_iter windows over a
  BTreeMap<&str, u64>.

## Not established

- The real key and value types: only their layout (16-byte str-like key, 8-byte value) reaches this code.

## Reproduce

    python3 research/work-items/RE-001-i3926-str-u64-dedup-by/verify.py            # rebuild twice, compare
    python3 research/work-items/RE-001-i3926-str-u64-dedup-by/verify.py --static   # committed bytes only
